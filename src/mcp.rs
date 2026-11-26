use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::analysis::analyze_image;
use crate::banners::extract_banners;
use crate::extractors::registry;
use crate::file_artifacts::{export_file_artifact, scan_file_artifacts};
use crate::framework_info::framework_info;
use crate::hpak::{export_hpak_physdump, scan_hpak_info};
use crate::image::{MemoryImage, inspect_image};
use crate::isf_info::inspect_isf;
use crate::layer_writer::{list_layers, write_layer};
use crate::linux_arm_checks::{scan_linux_check_evt_arm, scan_linux_check_syscall_arm};
use crate::linux_arp::scan_linux_arp;
use crate::linux_aslr_shift::scan_linux_aslr_shift;
use crate::linux_banner::extract_linux_banners;
use crate::linux_bash_history::{scan_linux_bash_hash, scan_linux_bash_history};
use crate::linux_boottime::scan_linux_boottime;
use crate::linux_capabilities::scan_linux_capabilities;
use crate::linux_check_afinfo::scan_linux_check_afinfo_with_tasks;
use crate::linux_check_creds::scan_linux_check_credentials;
use crate::linux_check_fops::scan_linux_check_fops;
use crate::linux_check_idt::scan_linux_check_idt_with_tasks;
use crate::linux_check_inline_kernel::scan_linux_check_inline_kernel;
use crate::linux_check_modules::scan_linux_check_modules;
use crate::linux_check_syscall::scan_linux_check_syscall_with_tasks;
use crate::linux_check_tty::scan_linux_check_tty;
use crate::linux_cpuinfo::scan_linux_cpuinfo;
use crate::linux_dentry_cache::scan_linux_dentry_cache_with_options;
use crate::linux_dmesg::scan_linux_dmesg;
use crate::linux_dynamic_env::{scan_linux_bash_environment, scan_linux_dynamic_environment};
use crate::linux_ebpf::scan_linux_ebpf;
use crate::linux_elfs::scan_linux_elfs_with_dump;
use crate::linux_envars::scan_linux_envars;
use crate::linux_fbdev::scan_linux_fbdev;
use crate::linux_file_descriptors::scan_linux_file_descriptors;
use crate::linux_find_file::scan_linux_find_files;
use crate::linux_ftrace::scan_linux_ftrace;
use crate::linux_getcwd::scan_linux_getcwd;
use crate::linux_hidden_modules::scan_linux_hidden_modules;
use crate::linux_info_regs::scan_linux_info_regs;
use crate::linux_iomem::{scan_linux_iomem, scan_linux_iomem_volatility2};
use crate::linux_kallsyms::{LinuxKallsymsSources, scan_linux_kallsyms_with_sources};
use crate::linux_kernel_opened_files::scan_linux_kernel_opened_files;
use crate::linux_keyboard_notifiers::scan_linux_keyboard_notifiers;
use crate::linux_kthreads::scan_linux_kthreads;
use crate::linux_ldrmodules::scan_linux_ldrmodules;
use crate::linux_lime_info::scan_linux_lime_info;
use crate::linux_list_raw::scan_linux_list_raw;
use crate::linux_lsof::scan_linux_lsof;
use crate::linux_malfind::scan_linux_malfind_with_dump;
use crate::linux_maps::scan_linux_maps;
use crate::linux_memory_regions::{
    dump_linux_memory_map, dump_linux_process_maps, scan_linux_apihooks, scan_linux_library_list,
    scan_linux_librarydump, scan_linux_memmap, scan_linux_memory_regions, scan_linux_plthook,
    scan_linux_proc_maps, scan_linux_proc_maps_rb, scan_linux_procdump, scan_linux_vma_regex,
};
use crate::linux_module_extract::{dump_linux_module_elf, export_linux_module_core};
use crate::linux_modules::scan_linux_lsmod;
use crate::linux_modxview::scan_linux_modxview;
use crate::linux_mount_cache::scan_linux_mount_cache;
use crate::linux_netfilter::scan_linux_netfilter;
use crate::linux_netstat::scan_linux_netstat;
use crate::linux_network::{scan_linux_network, scan_linux_tcp, scan_linux_udp};
use crate::linux_network_interfaces::scan_linux_network_interfaces;
use crate::linux_page_cache::{export_linux_page_cache, scan_linux_page_cache};
use crate::linux_perf_events::scan_linux_perf_events;
use crate::linux_pidhashtable::scan_linux_pidhashtable;
use crate::linux_pkt_queues::scan_linux_pkt_queues;
use crate::linux_process_hollow::scan_linux_process_hollow;
use crate::linux_process_memory::scan_linux_process_memory;
use crate::linux_process_spoofing::scan_linux_process_spoofing;
use crate::linux_process_stack::scan_linux_process_stack;
use crate::linux_processes::scan_linux_processes;
use crate::linux_psaux::scan_linux_psaux;
use crate::linux_pscallstack::scan_linux_pscallstack;
use crate::linux_psenv::scan_linux_psenv;
use crate::linux_pslist::scan_linux_pslist_with_dump;
use crate::linux_pslist_cache::scan_linux_pslist_cache;
use crate::linux_psscan::scan_linux_psscan;
use crate::linux_psxview::scan_linux_psxview;
use crate::linux_ptrace::scan_linux_ptrace;
use crate::linux_recover_fs::scan_linux_recover_fs;
use crate::linux_route_cache::scan_linux_route_cache;
use crate::linux_sk_buff_cache::scan_linux_sk_buff_cache;
use crate::linux_slabinfo::scan_linux_slabinfo;
use crate::linux_sockscan::scan_linux_sockscan;
use crate::linux_sockstat::scan_linux_sockstat;
use crate::linux_strings::scan_linux_strings;
use crate::linux_threads::scan_linux_threads;
use crate::linux_tmpfs::scan_linux_tmpfs;
use crate::linux_tracepoints::scan_linux_tracepoints;
use crate::linux_truecrypt::scan_linux_truecrypt_passphrases;
use crate::linux_unix_sockets::scan_linux_unix_sockets_with_descriptors;
use crate::linux_vma_cache::scan_linux_vma_cache;
use crate::linux_vma_yara::scan_linux_vma_yara;
use crate::linux_vmcoreinfo::scan_linux_vmcoreinfo;
use crate::machoinfo::scan_macho_info;
use crate::macos_adium::dump_macos_adium_messages;
use crate::macos_api_hooks::scan_macos_api_hooks;
use crate::macos_arp::scan_macos_arp;
use crate::macos_bash::scan_macos_bash;
use crate::macos_bash_hash::scan_macos_bash_hash;
use crate::macos_boot_args::scan_macos_boot_args;
use crate::macos_calendar::scan_macos_calendar;
use crate::macos_check_fop::scan_macos_check_fop;
use crate::macos_check_mig_table::scan_macos_check_mig_table;
use crate::macos_check_syscall_shadow::scan_macos_check_syscall_shadow;
use crate::macos_compressed_swap::dump_macos_compressed_swap;
use crate::macos_contacts::scan_macos_contacts;
use crate::macos_dead_procs::scan_macos_dead_processes;
use crate::macos_dead_sockets::scan_macos_dead_sockets;
use crate::macos_dead_vnodes::scan_macos_dead_vnodes;
use crate::macos_devfs::scan_macos_devfs;
use crate::macos_dmesg::scan_macos_dmesg;
use crate::macos_dump_file::dump_macos_file;
use crate::macos_dump_map::dump_macos_memory_map;
use crate::macos_dyld_maps::scan_macos_dyld_maps;
use crate::macos_gkextmap::scan_macos_gkextmap;
use crate::macos_ifconfig::scan_macos_ifconfig;
use crate::macos_interest_handlers::scan_macos_interest_handlers;
use crate::macos_ip_filters::scan_macos_ip_filters;
use crate::macos_kauth::scan_macos_kauth;
use crate::macos_kernel_api_hooks::scan_macos_kernel_api_hooks;
use crate::macos_kernel_classes::scan_macos_kernel_classes;
use crate::macos_kernel_tables::scan_macos_kernel_tables;
use crate::macos_kevents::scan_macos_kevents;
use crate::macos_keychain::scan_macos_keychain;
use crate::macos_ldrmodules::scan_macos_ldrmodules;
use crate::macos_librarydump::dump_macos_libraries;
use crate::macos_list_files::scan_macos_list_files;
use crate::macos_list_raw::scan_macos_list_raw;
use crate::macos_list_zones::scan_macos_list_zones;
use crate::macos_lsmod::scan_macos_lsmod;
use crate::macos_lsmod_iokit::scan_macos_lsmod_iokit;
use crate::macos_lsof::scan_macos_lsof;
use crate::macos_machine_info::scan_macos_machine_info;
use crate::macos_malfind::scan_macos_malfind_with_dump;
use crate::macos_memdump::dump_macos_process_memory;
use crate::macos_memory_regions::scan_macos_memory_regions;
use crate::macos_moddump::dump_macos_modules;
use crate::macos_mounts::scan_macos_mounts;
use crate::macos_network::scan_macos_network_filtered;
use crate::macos_notes::dump_macos_notes;
use crate::macos_notifiers::scan_macos_notifiers;
use crate::macos_orphan_threads::scan_macos_orphan_threads;
use crate::macos_pgrp_hash::scan_macos_pgrp_hash;
use crate::macos_pid_hash::scan_macos_pid_hash;
use crate::macos_procdump::dump_macos_process_executables;
use crate::macos_process_arguments::scan_macos_process_arguments;
use crate::macos_process_environment::scan_macos_process_environment;
use crate::macos_processes::scan_macos_processes;
use crate::macos_profile::scan_macos_profile;
use crate::macos_psxview::scan_macos_psxview;
use crate::macos_recover_filesystem::recover_macos_filesystem;
use crate::macos_routes::scan_macos_routes;
use crate::macos_sessions::scan_macos_sessions;
use crate::macos_socket_filters::scan_macos_socket_filters;
use crate::macos_strings::scan_macos_strings;
use crate::macos_sysctl::scan_macos_sysctl;
use crate::macos_tasks::scan_macos_tasks;
use crate::macos_threads::scan_macos_threads;
use crate::macos_timers::scan_macos_timers;
use crate::macos_trustedbsd::scan_macos_trustedbsd;
use crate::macos_version::scan_macos_version;
use crate::macos_vfsevents::scan_macos_vfsevents;
use crate::patcher::{DEFAULT_MAX_PAGES, scan_patcher};
use crate::process_tree::{
    scan_linux_process_tree_with_options, scan_macos_process_tree,
    scan_windows_process_tree_with_filters,
};
use crate::regex_scan::regex_scan_image;
use crate::search::{SearchEncoding, search_image};
use crate::strings::extract_image_strings;
use crate::timeline::scan_timeline;
use crate::vmcore_info::{scan_qemu_info, scan_vbox_info};
use crate::vmscan::scan_vmscan;
use crate::vmware_info::scan_vmware_info;
use crate::windows_amcache::scan_windows_amcache;
use crate::windows_api_hooks::scan_windows_api_hooks;
use crate::windows_atoms::scan_windows_atoms;
use crate::windows_auditpol::scan_windows_auditpol;
use crate::windows_bigpools::scan_windows_bigpools_with_pdb;
use crate::windows_bioskbd::scan_windows_bios_keyboard;
use crate::windows_cachedump::scan_windows_cachedump;
use crate::windows_callbacks::scan_windows_callbacks_with_pdb;
use crate::windows_certificates::scan_windows_certificates;
use crate::windows_clipboard::scan_windows_clipboard;
use crate::windows_command_history::scan_windows_command_history;
use crate::windows_command_lines::scan_windows_command_lines_with_pdb;
use crate::windows_consoles::scan_windows_consoles;
use crate::windows_debugregisters::scan_windows_debugregisters;
use crate::windows_device_tree::scan_windows_device_tree;
use crate::windows_direct_syscalls::{
    scan_windows_direct_syscalls, scan_windows_indirect_syscalls,
};
use crate::windows_dlldump::scan_windows_dlldump;
use crate::windows_driver_irp::scan_windows_driver_irp;
use crate::windows_driver_module::scan_windows_driver_modules;
use crate::windows_driver_objects::scan_windows_driver_objects;
use crate::windows_dumpcerts::scan_windows_dumpcerts;
use crate::windows_editbox::scan_windows_editbox;
use crate::windows_envars::scan_windows_envars_with_pdb;
use crate::windows_etwpatch::scan_windows_etwpatch;
use crate::windows_event_hooks::scan_windows_event_hooks;
use crate::windows_evtlogs::scan_windows_evtlogs;
use crate::windows_files::scan_windows_files_with_pdb;
use crate::windows_gahti::scan_windows_gahti;
use crate::windows_gdi_timers::scan_windows_gdi_timers;
use crate::windows_getcellroutine::scan_windows_getcellroutine;
use crate::windows_gui_sessions::scan_windows_gui_sessions;
use crate::windows_handles::scan_windows_handles_with_pdb;
use crate::windows_hashdump::scan_windows_hashdump;
use crate::windows_hibinfo::scan_windows_hibinfo;
use crate::windows_hollow_processes::scan_windows_hollow_processes;
use crate::windows_iat::scan_windows_iat;
use crate::windows_idt_gdt::scan_windows_idt_gdt;
use crate::windows_iehistory::scan_windows_iehistory_with_options;
use crate::windows_impscan::scan_windows_impscan;
use crate::windows_info::scan_windows_info;
use crate::windows_joblinks::scan_windows_joblinks_with_pdb;
use crate::windows_kdbgscan::scan_windows_kdbgscan;
use crate::windows_kernel_modules::{
    dump_windows_kernel_module, scan_windows_kernel_modules_with_pdb, scan_windows_modscan,
};
use crate::windows_kpcrs::scan_windows_kpcrs;
use crate::windows_lsadump::scan_windows_lsadump;
use crate::windows_malfind::scan_windows_malfind_with_dump;
use crate::windows_mbrscan::scan_windows_mbrs;
use crate::windows_memmap::scan_windows_memmap_with_dump;
use crate::windows_memory_regions::{scan_windows_memory_regions_filtered, scan_windows_vad_walk};
use crate::windows_message_hooks::scan_windows_message_hooks;
use crate::windows_mftscan::scan_windows_mft_with_options;
use crate::windows_modules::scan_windows_modules_with_pdb;
use crate::windows_multiscan::scan_windows_multiscan;
use crate::windows_mutants::scan_windows_mutants;
use crate::windows_network::{
    scan_windows_connections, scan_windows_connscan, scan_windows_network,
};
use crate::windows_notepad::scan_windows_notepad;
use crate::windows_objtypescan::scan_windows_objtypescan;
use crate::windows_orphan_kernel_threads::scan_windows_orphan_kernel_threads;
use crate::windows_pe_symbols::scan_windows_pe_symbols_from_source;
use crate::windows_peb_masquerade::scan_windows_peb_masquerade;
use crate::windows_pedump::scan_windows_pe_dump;
use crate::windows_pool_peek::scan_windows_pool_peek;
use crate::windows_pool_scan::scan_windows_pool_with_pdb;
use crate::windows_pool_tracker::scan_windows_pool_tracker;
use crate::windows_privileges::scan_windows_privileges;
use crate::windows_procdump::scan_windows_procdump;
use crate::windows_processes::{scan_windows_processes, scan_windows_processes_with_pdb};
use crate::windows_processghosting::scan_windows_processghosting;
use crate::windows_pslist::scan_windows_pslist;
use crate::windows_psscan::scan_windows_psscan;
use crate::windows_psxview::scan_windows_psxview;
use crate::windows_raw2dmp::convert_windows_raw_to_dmp;
use crate::windows_registry::{dump_windows_registry_hives, scan_windows_registry};
use crate::windows_registry_hives::{
    scan_windows_registry_hivelist, scan_windows_registry_hives, scan_windows_registry_hivescan,
};
use crate::windows_scheduled_tasks::scan_windows_scheduled_tasks;
use crate::windows_screenshot::dump_windows_screenshots;
use crate::windows_service_sids::scan_windows_service_sids;
use crate::windows_services::scan_windows_services_with_pdb;
use crate::windows_sessions::scan_windows_sessions;
use crate::windows_shellbags::scan_windows_shellbags;
use crate::windows_shimcache::scan_windows_shimcache;
use crate::windows_shimcache_mem::scan_windows_shimcache_mem;
use crate::windows_shutdown_time::scan_windows_shutdown_time;
use crate::windows_sids::scan_windows_sids;
use crate::windows_skeleton_key_check::scan_windows_skeleton_key_check;
use crate::windows_sockscan::scan_windows_sockscan;
use crate::windows_ssdt::scan_windows_ssdt;
use crate::windows_statistics::scan_windows_statistics;
use crate::windows_strings::{scan_windows_strings, scan_windows_strings_file};
use crate::windows_suspended_threads::scan_windows_suspended_threads;
use crate::windows_suspicious_threads::scan_windows_suspicious_threads;
use crate::windows_svc_diff::scan_windows_svc_diff;
use crate::windows_symlinkscan::scan_windows_symlinks;
use crate::windows_threads::scan_windows_threads_with_pdb;
use crate::windows_timers::scan_windows_timers;
use crate::windows_truecrypt::scan_windows_truecrypt_passphrases;
use crate::windows_truecrypt_master::scan_windows_truecrypt_master_keys;
use crate::windows_truecrypt_summary::scan_windows_truecrypt_summary;
use crate::windows_unhooked_syscalls::scan_windows_unhooked_syscalls;
use crate::windows_unloaded_modules::scan_windows_unloaded_modules;
use crate::windows_user_handles::scan_windows_user_handles;
use crate::windows_userassist::scan_windows_userassist;
use crate::windows_vad_dump::{dump_windows_mapped_files, dump_windows_vad};
use crate::windows_vad_regex_scan::scan_windows_vad_regex;
use crate::windows_vad_yara_scan::scan_windows_vad_yara;
use crate::windows_verinfo::scan_windows_verinfo;
use crate::windows_virtmap::scan_windows_virtmap;
use crate::windows_win10cookie::scan_windows_ob_header_cookie;
use crate::windows_windows::{scan_windows_windows, scan_windows_wintree};
use crate::windows_windowstations::{
    scan_windows_deskscan, scan_windows_desktops, scan_windows_windowstations,
};
use crate::yara_scan::scan_yara_image;

const SERVER_NAME: &str = "mae-codex";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_READ_BYTES: usize = 4096;

pub fn serve_stdio() -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.context("failed reading MCP input")?;
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                write_response(
                    &mut stdout,
                    json!({
                        "jsonrpc":"2.0",
                        "id":null,
                        "error":{"code":-32700,"message":format!("parse error: {error}")}
                    }),
                )?;
                continue;
            }
        };
        let response = handle_request(&request);
        if let Some(response) = response {
            write_response(&mut stdout, response)?;
        }
    }
    Ok(())
}

fn write_response(stdout: &mut impl Write, value: Value) -> Result<()> {
    serde_json::to_writer(&mut *stdout, &value)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

fn handle_request(request: &Value) -> Option<Value> {
    let method = request.get("method")?.as_str()?;
    let id = request.get("id").cloned()?;
    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => Ok(initialize_result(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools":tool_definitions()})),
        "tools/call" => call_tool(&params),
        other => {
            return Some(json!({
                "jsonrpc":"2.0",
                "id":id,
                "error":{"code":-32601,"message":format!("unknown method: {other}")}
            }));
        }
    };

    Some(match result {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err(error) => json!({
            "jsonrpc":"2.0",
            "id":id,
            "error":{"code":-32602,"message":format!("{error:#}")}
        }),
    })
}

fn initialize_result(params: &Value) -> Value {
    let protocol = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("2025-03-26");
    json!({
        "protocolVersion": protocol,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        "instructions": "MAE analyzes memory images read-only. Its explicit file-export tool can create a new output file at a requested destination and refuses to overwrite. Tool text content is a compact summary; read structuredContent for full evidence. Treat results as evidence: cite offsets, distinguish incomplete checks from negative findings, and never infer absence from an unsupported or incomplete extractor."
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        tool(
            "mae_inspect_image",
            "Identify a memory image's size and recognized container signature. This is a fast, read-only first step.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_machoinfo",
            "Read a supported little-endian 32-bit or 64-bit Mach-O memory-dump header and list its LC_SEGMENT/LC_SEGMENT_64 file offsets, memory addresses, and sizes. Reports malformed command tables and segment file ranges extending past the image.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Mach-O memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_layerwriter_list",
            "List MAE's primary raw or mapped physical memory layer, including its size and range count. This does not write a file.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_layerwriter",
            "Export MAE's primary raw or mapped physical memory layer to a new local file. Mapped physical gaps are zero-filled; raw copies are labeled when physical mapping is unavailable. Existing destinations are rejected and output is capped at 1 TiB.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"destination":{"type":"string","description":"New local output file path; existing files are rejected"},"block_size":{"type":"integer","minimum":1,"maximum":134217728,"default":5242880}},"required":["path","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_framework_info",
            "List MAE's package version, build target, registered extractors, and each extractor's current state and limitations.",
            json!({"type":"object","properties":{},"additionalProperties":false}),
        ),
        tool(
            "mae_timeliner",
            "Build a time-ordered timeline from supported Windows, Linux, and macOS timestamp sources. Windows includes MFT, Shimcache, UserAssist, Scheduled Tasks, Amcache, threads, unloaded modules, network endpoints, and sessions; Linux includes Bash history, boot time, available active-task creation times, and open-file inode access/change/modification times; macOS includes Bash history. Returns raw FILETIME where applicable, Unix microseconds, UTC display, event type, source, and evidence offsets. Incomplete sources are reported, and recovered artifacts may be stale or smeared.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_events":{"type":"integer","minimum":1,"maximum":100000,"default":100000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_vmscan",
            "Scan the start of every mapped physical page for the five known Intel VMCS revision signatures bundled with Volatility 3 Framework 2.28.2. Validate abort status, VMCS link pointer, host virtualization bit, guest/host CR3 values, and reserved guest CR4 bits; return architecture, physical offset, EPT, and guest CR3. Scanning is limited to mapped physical ranges and reports result caps and unsupported image mappings.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_isf_info",
            "Inspect a Volatility 3 ISF JSON or XZ-compressed ISF profile. Reports metadata plus counts of symbols, user types, base types, and enums; does not prove that the profile matches a memory image.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Path to an ISF JSON or .json.xz file"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_analyze_image",
            "Run container and OS marker checks, then invoke supported OS-specific process, Windows command-line/user-mode and linked or pool-scanned kernel driver, file, thread, mutex, registry hive/key/value, service, handle/VAD/network, Linux process and thread groups, process arguments/environment/Bash history/memory regions/modules/network, and ELF/PE/PDF/ZIP/GZIP/SQLite candidate extractors. Returns bounded artifact summaries with per-extractor status and limitations in structuredContent; text content is a compact summary. Unsupported artifact types remain explicit.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_search_memory",
            "Search a memory image for an exact ASCII and UTF-16LE string and return file offsets as evidence.",
            json!({"type":"object","properties":{"path":{"type":"string"},"query":{"type":"string"},"max_hits":{"type":"integer","minimum":1,"maximum":1000,"default":100}},"required":["path","query"],"additionalProperties":false}),
        ),
        tool(
            "mae_extract_strings",
            "Extract printable ASCII and UTF-16LE strings with offsets. Use a sensible min_chars and max_results to keep the evidence bounded.",
            json!({"type":"object","properties":{"path":{"type":"string"},"min_chars":{"type":"integer","minimum":2,"maximum":1024,"default":8},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_file_artifacts",
            "Scan mapped memory for structurally plausible ELF, PE, PDF, ZIP/GZIP member, and SQLite database candidates. Returns bounded offsets, declared sizes, and format validation evidence; it does not write recovered files.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_export_file_artifact",
            "Export one file candidate previously reported by MAE. Requires its source file offset and a new destination path; existing files are never overwritten. ZIP candidates export validated member contents; SQLite candidates export their header-declared database span when mapped contiguously; PE candidates are rebuilt into a section-based file layout from loaded memory and may retain runtime changes or omit unavailable sections.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Source memory image path"},"file_offset":{"type":"integer","minimum":0,"description":"File offset of a candidate returned by mae_file_artifacts"},"destination":{"type":"string","description":"New local output file path; an existing path is rejected"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path","file_offset","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_read_memory",
            "Read a bounded raw byte range by file offset and return hex plus printable ASCII. This is an evidence lookup, not virtual-address translation.",
            json!({"type":"object","properties":{"path":{"type":"string"},"offset":{"type":"integer","minimum":0},"length":{"type":"integer","minimum":1,"maximum":4096,"default":256}},"required":["path","offset"],"additionalProperties":false}),
        ),
        tool(
            "mae_read_process_memory",
            "Read up to 4096 bytes from a process virtual address through its recovered page tables. Provide the PID and address from a process, command-line, or memory-region result; Linux kernel virtual addresses can be read through shared mappings when present. Address accepts decimal or a 0x-prefixed hexadecimal string. Returns bytes as hex and printable ASCII with profile and translation evidence.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"virtual_address":{"type":"string","description":"Decimal or 0x-prefixed hexadecimal virtual address"},"length":{"type":"integer","minimum":1,"maximum":4096,"default":256}},"required":["path","pid","virtual_address"],"additionalProperties":false}),
        ),
        tool(
            "mae_banners",
            "Scan memory images for Linux and Darwin kernel version strings and known Windows kernel CodeView PDB identities. Reports offsets, any available physical address, scan limits, and diagnostics. Windows PDB identities identify a kernel symbol file but do not provide the exact Windows product/build string.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_banner",
            "Recover Linux kernel version banners without symbols. Returns file offsets and a complete-scan status.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000,"default":20}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_lime_info",
            "Report the physical start, inclusive end, and size of every validated segment in a little-endian LiME image, matching the fields exposed by Volatility 2 LiMEInfo.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_aslr_shift",
            "Report x86_64 Linux virtual and physical kernel relocation shifts after validating the exact-profile init_task symbol against the recovered PID 0 task and captured page tables. The physical shift is relative to 0xffffffff80000000; unsupported or mismatched layouts return no shift.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_arp",
            "Recover Linux IPv4 and IPv6 neighbor-cache entries from exact-profile neigh_tables and hash-bucket structures. Returns IP address, link-layer address, device name, kernel addresses, scan bounds, and partial-read diagnostics. Requires supported x86_64 layouts.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_processes",
            "Scan supported Windows 7/XP layouts, or automatically retrieve and verify the kernel PDB for an unsupported Windows image. PDB-derived AMD64 offsets support EPROCESS candidate scanning and a reciprocal active-list walk when PsActiveProcessHead, the kernel base, and System page tables validate; a crash-dump KDBG is used when present, while raw images can resolve the base from the matching in-memory PE CodeView identity. Remaining candidates are marked nonmembers only after complete closure. An optional PID returns only that candidate after the full scan; candidate_count preserves the unfiltered total.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local PDB; it is used only after CodeView identity verification"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter applied after scanning all candidates"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pslist",
            "List Windows processes verified in the active EPROCESS list. Returns virtual offsets by default, optional physical offsets, PID/PPID, image name, creation and exit times, thread/WoW64 fields from supported fixed layouts or a matching PDB, session IDs when session-space data is readable, and cached handle counts when _HANDLE_TABLE.HandleCount is readable. Supply a PDB for supported AMD64 layouts when needed; MAE verifies it against the image's CodeView identity. Incomplete list walks retain diagnostics and omit candidates whose membership is unknown.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pids":{"type":"array","items":{"type":"integer","minimum":0},"description":"Optional process ID filter"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"physical":{"type":"boolean","default":false,"description":"Return physical offsets in the offset field"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_psscan",
            "Find Windows processes through the Pro\\xe3 and Proc EPROCESS pool tags, then require MAE's supported-layout EPROCESS field checks. Returns PID/PPID, image name, pool tag, offset, thread and cached handle counts, session ID, WoW64 state, active-list membership, process times, and file-output status when available. Supports Windows 7 SP1 x64 and XP SP2/SP3 x86 pool headers plus PDB-described AMD64 pool headers when the matching PDB has all required fields. Process dumping is not implemented. Pool candidates may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"array","items":{"type":"integer","minimum":0},"description":"Optional process ID filters"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"physical":{"type":"boolean","default":false,"description":"Return physical offsets in the offset field"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_psxview",
            "Compare validated Windows EPROCESS physical candidates with reciprocal ActiveProcessLinks, PspCidTable membership, process handles referenced by recovered CSRSS processes, and pool-scanned ETHREAD owner PIDs on fixed Windows 7/XP layouts. Preserves unknown values when a walk is unavailable or incomplete; CSRSS negative membership requires complete recovered CSRSS handle-table walks. PspCidTable and CSRSS views do not independently recover candidate processes; the physical scan is not Volatility's pool-tag PsScan, and session/desktop views remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_statistics",
            "Walk supported Windows System page tables and count mapping extents, covered 4 KiB pages, large-page mappings, nonpresent entries, unreadable ranges, and page tables read. Supports Windows 7/AMD64 and XP x86 with KPCR-validated PAE mode. Mapping-extent counts use Volatility's counting unit; 4 KiB coverage totals are also provided. Nonpresent entries are grouped rather than split into pagefile, transition, or other states; the traversal is capped at 500,000 page tables.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_virtmap",
            "Enumerate Windows system virtual-address regions using an image-matched AMD64 kernel PDB. Returns the region enum label, start address, inclusive end address, and byte size. Supports _MI_VISIBLE_STATE.SystemVaRegions, embedded SystemVaType arrays, and standalone MiSystemVaType arrays; x86-specific layouts are not yet supported.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_truecrypt_passphrase",
            "Search a recovered loaded truecrypt.sys module's PE .data section for cached Password structures. Returns passphrase bytes that meet the minimum length, printable ASCII, and three-zero-padding checks, plus whether the expected NUL terminator is present and module/address evidence. Only loaded TrueCrypt modules are scanned; unloaded modules and other encryption products are not covered.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"minimum_length":{"type":"integer","minimum":1,"maximum":64,"default":5},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_truecrypt_summary",
            "Correlate TrueCrypt-related processes, loaded kernel modules, services, symbolic links, file objects, driver objects, and cached passphrases. Returns source-plugin completeness and bounded evidence rows. TrueCrypt 7.0a/7.1a device-extension/master-key recovery, uninstall-version lookup, and image comparison are pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_truecrypt_master",
            "Recover TrueCrypt 7.0a/7.1a AMD64 master keys from PDB-validated FILE_DEVICE_DISK objects owned by a TrueCrypt driver. Returns key bytes and hash, container path, algorithm/mode, volume flags, and source addresses. Supports Windows 10 build 19041 and Windows 11 build 26100; other versions/builds and x86 are not supported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"version":{"type":"string","enum":["7.0a","7.1a"],"default":"7.1a"},"output_directory":{"type":"string","description":"Optional new directory for raw 64-byte master-key files"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_verinfo",
            "Extract fixed file/product versions, flags, OS/type/date fields, and RT_VERSION StringFileInfo values from loaded Windows process modules and kernel drivers. Returns one row per image and marks images with no readable fixed version resource explicitly. Reads the loaded PE virtual image; Volatility's optional extensive physical OriginalFilename fallback is not implemented.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_iat",
            "Enumerate import functions from each supported Windows process's main executable. Returns the expected library, bound flag, function or ordinal, IAT slot address, and current resolved target; the target is useful for hook triage but is not independently classified.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_api_hooks",
            "Compare main executable IAT targets with supported Windows process module ranges. Returns the target address/module and whether it falls inside the named import library. Outside-library targets are review leads because forwarded exports can resolve in other DLLs; this does not prove a hook.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_direct_system_calls",
            "Find x64 direct SYSCALL invocation blocks in supported Windows process VADs. Reports process, mapped range/path, address, disassembly, byte coverage, and per-process diagnostics. Excludes ntdll.dll and win32u.dll and treats matches as technique indicators rather than proof of malicious intent.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_malware_direct_system_calls",
            "Volatility malware/direct_system_calls-compatible entry point. Find direct x64 SYSCALL invocation blocks in supported Windows process VADs, with validated register writes and a return instruction. Excludes ntdll.dll and win32u.dll. Results are indicators for review, not proof of malicious intent.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_indirect_system_calls",
            "Find x64 indirect syscall blocks that set RAX/R10 and jump through a RIP-relative pointer into ntdll.dll or win32u.dll. Returns source range, syscall target, disassembly, and per-process scan coverage. Matches indicate a technique, not malicious intent.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_malware_indirect_system_calls",
            "Volatility malware/indirect_system_calls-compatible entry point. Detect x64 blocks that set RAX/R10 and use a RIP-relative indirect jump to a SYSCALL instruction in ntdll.dll or win32u.dll. Returns disassembly and memory-range evidence; findings are not proof of malicious intent.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_etwpatch",
            "Inspect selected ETW exports in loaded ntdll.dll and advapi32.dll images. Returns function addresses whose first byte is RET (0xC3) or near JMP (0xE9), per-process/module scan status, and limitations. These opcode patterns are suspicious indicators, not proof of malicious patching.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_unhooked_system_calls",
            "Compare the first 32 bytes of selected ntdll syscall exports across supported Windows processes. Returns every observed byte variant, architecture, process membership, and whether implementations differ. Differences are investigation leads; module-version differences and process-specific state can also explain them.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter; a single-process filter cannot establish cross-process consistency"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pe_symbols",
            "Resolve PE exports by name or exact absolute address, from loader-listed process modules or recovered loaded kernel modules. The base kernel uses its identity-matched AMD64 PDB; other kernel modules use their own CodeView-identity-matched PDB when available. Returns process/module context, symbol VA/RVA, and unresolved requests. Modules without readable RSDS records or retrievable PDBs fall back to PE exports; imports, forwarded-export recursion, manually mapped images, broader layouts, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"module":{"type":"string","description":"DLL/module name, such as ntdll.dll or ntoskrnl.exe"},"symbols":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":4096,"description":"Named PE/PDB symbols to resolve"},"addresses":{"type":"array","items":{"oneOf":[{"type":"integer","minimum":1},{"type":"string","pattern":"^(0[xX][0-9a-fA-F]+|[0-9]+)$"}]},"minItems":1,"maxItems":4096,"description":"Exact absolute export or PDB function addresses to reverse-resolve"},"source":{"type":"string","enum":["kernel","processes"],"default":"processes","description":"Resolve in the base kernel PDB or in process DLLs"},"pid":{"type":"integer","minimum":0,"description":"Optional process filter; only applies to processes source"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","module"],"anyOf":[{"required":["symbols"]},{"required":["addresses"]}],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_skeleton_key_check",
            "Scan active LSASS cryptdll.dll mappings for RC4-HMAC KERB_ECRYPT structures. Flags Initialize/Decrypt pointers outside cryptdll and reports candidate pointers, VAD coverage, and diagnostics. Supports Windows 7/PDB-derived AMD64 VAD layouts. PDB function validation, disassembly fallback, x86, broader layouts, and image comparison are pending. Findings are indicators, not confirmation of malware.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional LSASS process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":4096,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pool_scan",
            "Scan mapped Windows memory for selected four-byte pool tags, defaulting to Volatility's builtin tags. Returns pool header candidates with offsets, block size, pool index/type, and known object-type labels. Supports fixed Windows 7 SP1 x64 and XP SP2/SP3 x86 layouts and identity-matched AMD64 PDB-described headers when required fields are present. Object-type checks, pool-state classification, virtual kernel-layer scanning, and image comparison are pending; candidates are not validated objects.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"tags":{"type":"array","items":{"type":"string","minLength":4,"maxLength":5},"maxItems":256,"description":"Optional pool tags; use Proã to select the legacy Pro-e3 tag; by default scans Volatility builtin tags"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_multiscan",
            "Run MAE's available Windows file, mutant, symbolic-link, kernel-module, thread, atom, window-station, network, and callback scanners as one result bundle. Each scan retains its own status and diagnostics. This does not yet include all Volatility 2 MultiScan scanners or image-comparison parity.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results_per_scanner":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_raw2dmp",
            "Convert a Windows AMD64 physical-memory image with an identity-matched kernel PDB into a create-only full DMP file. The header includes validated KDBG, process DTB, PDB globals, the matching KPCR debugger version block, KUSER system time, and processor count, and preserves mapped physical runs. Raw captures do not contain general CPU/exception state; x86, bitmap/small dumps, and image comparison are unsupported.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to the source physical-memory image"},"output":{"type":"string","description":"New DMP output path; existing files are never overwritten"}},"required":["path","output"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_objtypescan",
            "Scan Windows 7 SP1 x64 Obj\\xd4 pool allocations. Resolve _OBJECT_TYPE and _OBJECT_HEADER layouts from the identity-matched kernel PDB, then validate the object header Type pointer against ObpTypeObjectType. Returns validated type names, object/handle counts, key, pool type, and source offsets. XP/modern Windows and Volatility image comparison are pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pool_peek",
            "Inspect pool-tagged allocations from supported Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed headers. Filter by tag, allocation-size bounds, and the legacy pool-type parity check, then return a bounded hexdump beginning at the pool header. This does not validate object type, allocation state, owner, or virtual kernel address.",
            json!({"type":"object","properties":{"path":{"type":"string"},"tag":{"type":"string","minLength":4,"maxLength":4},"min_size":{"type":"integer","minimum":0,"maximum":4096,"default":0},"max_size":{"type":"integer","minimum":0,"maximum":4096,"default":4096},"paged":{"type":"boolean","default":false},"preview_bytes":{"type":"integer","minimum":0,"maximum":4096,"default":128},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","tag"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pool_tracker",
            "Read the KDBG PoolTrackTable from Windows major version 6 AMD64 full crash dumps or Windows 7 SP1 x64 raw images using an identity-matched kernel PDB. Returns tag usage counters for paged/nonpaged allocations, frees, and bytes, with optional tag filters and zero-byte entries. The pooltag.txt driver/reason whitelist and other raw/non-AMD64/modern layouts are not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"tags":{"type":"array","items":{"type":"string","minLength":4,"maxLength":4},"maxItems":256},"show_free":{"type":"boolean","default":false},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_malware_unhooked_system_calls",
            "Volatility malware/unhooked_system_calls-compatible entry point. Group 32-byte implementations of selected ntdll syscall stubs across process modules and report all variants with architecture and process IDs. Differences are review leads, not proof of malicious patching.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter; a single-process filter cannot establish cross-process consistency"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_impscan",
            "Disassemble executable sections of each supported process's main PE image and locate indirect CALL/JMP instructions that reference parsed IAT slots. Returns callsite addresses, branch kind, import, target, per-process scan status, and limitations. Supports Windows 7/PDB AMD64 and XP SP2/SP3 x86; it does not scan loaded DLL code or kernel ranges, and captured code pages are required.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":500000,"default":10000}} ,"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_hashdump",
            "Decrypt local SAM account LM/NT hashes when SYSTEM and SAM registry hives are readable. Returns usernames, RIDs, and password verifier hashes; it does not recover plaintext passwords. Domain credentials and cached logons are outside this extractor.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_hibinfo",
            "Read Windows PO_MEMORY_IMAGE hibr/wake header fields and check the Xpress marker. Returns header time/page metadata and diagnostics. Hibernation decompression, processor registers, PEB, and Windows version recovery are pending.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_evtlogs",
            "Recover validated legacy Windows XP EVT records from .evt files mapped in services.exe. Supports XP SP2/SP3 x86 only; modern EVTX logs are not handled.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Path to a Windows XP memory image"},"max_records":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_hpakinfo",
            "List HPAK section metadata, validate source bounds, and identify the PHYSDUMP section when present. Section-chain traversal is capped at 256 records.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Path to an HPAK memory container"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_hpakextract",
            "Extract the HPAK PHYSDUMP section to a new raw image, supporting uncompressed payloads and zlib streams. Output is capped at 1 TiB and an existing destination is never overwritten.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Path to an HPAK memory container"},"destination":{"type":"string","description":"New output file path"}},"required":["path","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_vboxinfo",
            "Validate a VirtualBox VBCORE ELF note and report its format/version/CPU descriptor and fully file-backed PT_LOAD memory ranges.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Path to a VirtualBox ELF core dump"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_qemuinfo",
            "Validate a QEMU CORE ELF note and report fully file-backed PT_LOAD physical memory ranges.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Path to a QEMU ELF core dump"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_vmwareinfo",
            "Parse VMware VMSS/VMSN group and tag metadata, report scalar tags and mapped physical memory runs. A VMEM input needs its sibling snapshot metadata file.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Path to a .vmem, .vmss, or .vmsn file"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_lsadump",
            "Decrypt named current LSA secret values from the SECURITY hive using the SYSTEM boot key. Returns secret bytes as hex; values may contain service credentials or other sensitive material and are not semantically classified.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_cachedump",
            "Decrypt current NL$ cached domain logon verifier entries using NL$KM from the SECURITY hive. Returns usernames, domains, domain names, and cached hashes; it does not recover plaintext passwords.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_command_lines",
            "Recover command lines for supported Windows processes by translating their PEB virtual addresses through each process page table. Returns file offsets, command-line buffers, and per-process availability details. A local AMD64 kernel PDB may provide process and PEB layouts after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_envars",
            "Recover Unicode environment variables for supported Windows processes through their PEBs and page tables. Returns process identifiers, environment-block addresses, variable names and values, per-process completion status, and explicit limits. XP flat VMware reads are disclosed as a hypothesis. A local AMD64 kernel PDB may provide process and PEB layouts after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_userassist",
            "Recover per-user Windows UserAssist execution history from NTUSER registry hives. Supports Windows 7 SP1 x64, XP SP3 x86, validated Windows 10 build 19041, and Windows 11 24H2 build 26100 value layouts. Returns ROT13-decoded item names, run counts, focus counts/durations, last-update timestamps, hive/key offsets, and bounded raw previews. Optionally filters the hive name; entries show observed registry history and do not prove successful execution.",
            json!({"type":"object","properties":{"path":{"type":"string"},"hive_name":{"type":"string","description":"Optional substring to restrict results to a user's NTUSER hive"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_shimcache",
            "Recover Windows Shimcache entries from the active SYSTEM AppCompatCache registry value on Windows 7 SP1 x64 and XP SP3 x86, or from the ahcache.sys memory AVL list on the validated Windows 11 24H2 build 26100 path. Returns paths, timestamps, available flags, source addresses or registry evidence, traversal status, result bounds, and limitations. Shimcache records are compatibility evidence and do not by themselves prove successful execution.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_shimcachemem",
            "Scan the Windows ahcache.sys memory AVL cache directly, independently of the SYSTEM registry AppCompatCache value. The memory layout is supported on Windows 11 24H2 build 26100 AMD64 with a matching kernel PDB; returns paths, last-modified times when present, record addresses, traversal status, and explicit limits.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_shellbags",
            "Recover Windows Shellbag file and folder records from standard NTUSER.DAT and UsrClass.dat Shell/ShellNoRoam registry trees. Supports Windows XP SP3 x86, Windows 7 SP1 x64, and the PDB-derived Windows 11 24H2 build 26100 path. Returns paths, short and Unicode names, file attributes, DOS timestamps, registry hive/key evidence, result bounds, and limitations. Folder-navigation records do not prove file execution or successful access.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_iehistory",
            "Recover resident Internet Explorer URL and DEST cache records from Windows 7 SP1 x64 or XP SP3 x86 process memory. Returns process IDs, cache types, URLs and DEST titles, cache filenames, FILETIME values, record addresses, source offsets, bounded response previews, and limitations. Set include_deleted/include_redirected to scan LEAK/REDR records; cache records may be stale and do not prove a user viewed the content.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"include_deleted":{"type":"boolean","default":false},"include_redirected":{"type":"boolean","default":false}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_cmdscan",
            "Recover console command histories from Windows 7 SP1 x64 conhost.exe or XP SP3 x86 csrss.exe. Returns application, command indices and strings, process/history virtual addresses, source offsets, validation status, and limitations. Old command slots may contain stale values.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_consoles",
            "Recover console metadata, attached process IDs when their process handles resolve, linked command histories, and screen-buffer rows from Windows 7 SP1 x64 conhost.exe or XP SP3 x86 csrss.exe. Returns titles when mapped, history commands, screen dimensions/rows, source offsets, status, and limitations. Executable aliases are not recovered.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_modules",
            "Compare file-backed PE images from supported process VADs with InLoadOrder, InMemoryOrder, and InInitializationOrder membership from Windows 7/XP fixed layouts or matching AMD64 kernel PDB layouts. Returns module bases, sizes, loader-list membership flags, PEB names, mapped file paths, per-process validation details, and limitations. Private or manually mapped images and kernel drivers are outside this extractor; incomplete VAD or PE reads are reported. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_dlldump",
            "Discover loader-listed Windows DLLs and reconstruct selected modules from AMD64 process memory. Optional PID, exact module base, and regex filters are supported. Output is memory-layout PE reconstruction with zero-filled missing pages and manifests; the new output directory must not exist. x86, manually mapped modules, and disk-identical reconstruction are not supported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"base":{"type":"string","description":"Optional decimal or 0x-prefixed module base"},"regex":{"type":"string","description":"Optional regex applied to module name and path"},"ignore_case":{"type":"boolean","default":false},"output_directory":{"type":"string","description":"New output directory; it must not already exist"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_dumpcerts",
            "Scan supported Windows process VADs for DER-prefixed X.509 certificates and PKCS private-key candidates, returning PID/virtual addresses, lengths, and SHA-256. Optional PID filtering and candidate exports are supported. Set physical=true to scan mapped physical/image bytes instead; PID filtering is unavailable in that mode. Full DER validation and OpenSSL subject parsing are pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter for the default process-VAD mode"},"physical":{"type":"boolean","default":false,"description":"Scan physical/image bytes instead of process VADs"},"output_directory":{"type":"string","description":"Optional new directory for candidate DER exports"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_kernel_modules",
            "Enumerate linked Windows kernel drivers using a matching AMD64 kernel PDB or supported Windows 7/XP layouts. The PDB-derived path is validated on Windows 10 build 19041 and Windows 11 build 26100. It validates KDBG and traverses PsLoadedModuleList with reciprocal-link and image-metadata checks. Returns driver bases, sizes, names, mapped offsets, list completeness, and limitations; XP may disclose a flat VMware page-frame hypothesis, and unlinked or unloaded modules are outside this check. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_modscan",
            "Scan mapped memory for MmLd pool allocations and validate Windows 7 SP1 x64 or XP SP2/SP3 x86 fixed-layout, or PDB-described AMD64, loader-entry candidates. Returns module base/size/names, candidate offsets, and whether DllBase appears in PsLoadedModuleList. XP PAE/non-PAE selection requires a valid KPCR self pointer. Pool entries can be stale or freed; absence from the list alone does not prove malicious activity. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_info",
            "Report Windows kernel and OS metadata from an identity-matched AMD64 PDB, validated PID 4 page tables, KDBG, KPCR, KUSER_SHARED_DATA, and the in-memory kernel PE header. Returns architecture, kernel base, DTB, system time, version/build, product type, system root, processor count, machine type, PE version/timestamp, source addresses, and explicit gaps. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_kdbgscan",
            "Scan AMD64 memory for plausible KDBG structures and validate candidate physical bytes through PID 4 page tables; on XP SP3 x86, recover the active KDBG through the validated KPCR.KdVersionBlock chain. Reports physical/file offsets when available, virtual addresses, kernel base, PsLoadedModuleList, validation status, bounds, and limitations. Other x86 builds and Windows 8+ encoded KdCopyDataBlock scanning are not implemented.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":4096,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_idt_gdt",
            "Decode the XP SP3 x86 CPU 0 IDT and GDT through the System page tables. Returns all 256 interrupt gates and 128 GDT descriptors, including handler addresses, selectors, descriptor types, privilege levels, limits, flags, and best-effort linked-module attribution. Other Windows builds and x64 are not supported.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_dump_windows_kernel_module",
            "Export one validated loaded AMD64 Windows kernel module by its base address from mae_windows_kernel_modules. Supply a new destination path. Unreadable 4 KiB ranges are zero-filled and recorded in an adjacent .mae.json manifest; output is virtual image layout, not PE disk-file layout. Existing output or manifest paths are rejected.",
            json!({"type":"object","properties":{"path":{"type":"string"},"base":{"type":"string","description":"Decimal or 0x-prefixed hexadecimal module base"},"destination":{"type":"string","description":"New module image output path"}},"required":["path","base","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pedump",
            "Reconstruct an in-memory PE at a supplied user-mode base in the selected Windows process or processes. Supply a new output directory; missing 4 KiB pages are zero-filled and listed in per-file manifests, and output section headers are adjusted to memory-layout addresses like Volatility PEDump. Supports AMD64 page tables; x86 and kernel-module mode are pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"base":{"type":"string","description":"Decimal or 0x-prefixed hexadecimal user-mode PE base"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter; omit to inspect all recovered active processes"},"output_directory":{"type":"string","description":"Directory for new dump and manifest files"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path","base","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_procdump",
            "Reconstruct each supported Windows process executable from PEB.ImageBaseAddress, writing a PE image and missing-page manifest into a new or existing output directory. Supports AMD64 page tables and optional PID filtering.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_notepad",
            "Recover candidate UTF-16 text from XP SP3 x86 notepad.exe default-heap entries flagged as carrying extra heap metadata. Candidates can include stale or unrelated strings.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_candidates":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_peb_masquerade",
            "Compare the EPROCESS short name, SeAuditProcessCreationInfo image path when available, and PEB ImagePathName/CommandLine. Reports the source strings and flags PEB UNICODE_STRING length or MaximumLength mismatches. Supports PDB-derived AMD64, Windows 7 SP1 x64, and XP SP2/SP3 x86 layouts; discrepancies are indicators and not proof of masquerading.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_hollow_processes",
            "Check whether a process PEB image base disagrees with kernel EPROCESS SectionBaseAddress, whether the executable VAD has PAGE_EXECUTE_WRITECOPY protection, and whether loader-listed modules map to VADs with expected protection. Mismatches are indicators, not proof. Supports Windows 7 SP1 x64 fixed offsets and matching AMD64 PDB layouts.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_processghosting",
            "Inspect active AMD64 PDB-backed EPROCESS.ImageFilePointer values and referenced FILE_OBJECT.DeletePending flags, plus file-backed VAD ControlArea.FilePointer DeletePending/DeleteOnClose flags. Reports process or mapped-file paths with null/deleted image objects. Matching PDB layouts only; findings are triage leads and image comparison is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_driver_objects",
            "Scan Windows 7 SP1 x64, XP SP3 x86, or the validated PDB-derived Windows 10 build 19041 and Windows 11 24H2 build 26100 paths for protected Driv-tag allocations containing validated Driver objects. Returns object offsets, start/size fields, names when available, pool metadata, and explicit limits; pool candidates may be stale and do not prove current loaded-driver membership.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_device_tree",
            "Scan protected Windows Driver pool candidates, then walk their DeviceObject/NextDevice lists and AttachedDevice stacks using matching AMD64 PDB layouts. Returns driver/device addresses and names when readable, attachment relationships, device types, pool evidence, and bounded incomplete status. Currently supports Windows 10 build 19041 and Windows 11 build 26100; pool objects may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":250000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_driver_irp",
            "Enumerate the 28 IRP major dispatch handlers from validated Windows Driver object pool candidates. Returns driver object offsets and names, handler addresses, linked kernel-module attribution, and matching kernel PDB function names when available. Pool candidates may be stale or freed; supported layouts are Windows 7 x64, XP SP3 x86, and selected PDB-derived AMD64 builds.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_driver_module",
            "Associate supported Windows Driver object pool candidates with loaded kernel-module image ranges. Returns driver object name, DriverStart/size, service key, module name/base/size, and whether each range matched a loaded module. Pool candidates may be stale; incomplete KDBG/module or driver-object scans keep unmatched membership unknown.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_handles",
            "Enumerate Windows process handle tables using matching AMD64 PDB layouts or supported Windows 7/XP layouts. Raw images resolve object-type metadata from the PDB-validated kernel base; crash dumps use KDBG. Returns process ID, handle value, access mask, decoded object type, object address, optional object-header name, FILE_OBJECT path, registry-key path when the matching PDB exposes KCB/name fields, and per-process table status. Unresolved records and unsupported fields remain explicit. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_files",
            "Scan Windows 7 SP1 x64, XP SP3 x86, or PDB-derived AMD64 paths validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100 for protected File-tag allocations containing FILE_OBJECT candidates. Returns source offsets, pointer/handle counts, access flags, file names when readable, pool metadata, page-frame source, and explicit limits; pool candidates may be stale or freed. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_mftscan",
            "Scan memory-image bytes for NTFS FILE/BAAD MFT records and parse resident STANDARD_INFORMATION, FILE_NAME, and $DATA metadata. Resident $DATA includes a bounded 256-byte preview and full-value SHA-256; optionally request complete resident values as Base64, capped at 16 MiB total. Nonresident $DATA reports its real size without recovering data runs. Carved records can be stale or smeared and are not proven to belong to a mounted volume.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000},"include_resident_data":{"type":"boolean","default":false,"description":"Include full resident $DATA values as Base64, with a 16 MiB scan-wide cap"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_threads",
            "Recover Windows threads from matching AMD64 PDB-derived active EPROCESS thread lists on validated Windows 10 builds 17134 and 19041 and Windows 11 build 26100, or scan protected Thre-tag pool allocations on Windows 7 SP1 x64 and XP SP3 x86. Returns PID/TID, separate StartAddress and Win32StartAddress values when available, times, source offsets, process-list PID, CID/list agreement, reciprocal-link status or pool metadata, and limitations. PDB results preserve forward-reachable entries after malformed backlinks or CIDs and mark the process list incomplete; pool candidates may be stale or freed. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_suspended_threads",
            "Find Windows threads with a nonzero SuspendCount whose KTHREAD State is not Terminated, using nested _ETHREAD/_KTHREAD offsets from a matching AMD64 PDB. Returns process/thread IDs and start addresses. Module and symbol attribution is not included; a suspended thread is a triage lead, not proof of malware.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_orphan_kernel_threads",
            "Scan Windows 7 SP1 x64 or XP SP3 x86 protected Thre-tag thread pool candidates, keep non-terminated threads owned by PID 4 or a recovered child process, then report kernel start addresses outside loaded module ranges. Pool records may be stale; matching PDB layouts and symbol attribution are pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_debugregisters",
            "Read debug registers from active AMD64 threads using matching PDB-derived _ETHREAD/_KTHREAD/_KTRAP_FRAME offsets. Reports threads with enabled debug registers pointing into file-backed process VADs, including the mapped file and protection. Supports matching PDB layouts only; module/symbol attribution is pending and findings are triage leads.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_suspicious_threads",
            "Check active AMD64 PDB-backed process threads' StartAddress and Win32StartAddress against their process VADs. Flags non-file-backed VADs and protection values other than PAGE_EXECUTE_WRITECOPY. This partial implementation does not compare the mapped executable path with the process image path; suspicious relationships are review leads, not proof of injection.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_mutants",
            "Scan Windows 7 SP1 x64, XP SP3 x86, or validated PDB-derived Windows 10 build 19041 and Windows 11 24H2 build 26100 paths for protected Mutant-tag allocations containing KMUTANT objects. Returns source and kernel virtual offsets, reference/handle counts, signal state, owner-thread/CID when readable, object names, pool metadata, page-frame source, and explicit limits; pool objects may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_registry_hives",
            "Scan Windows 7 SP1 x64, XP SP3 x86, or Windows 8.1+ AMD64 images with a matching kernel PDB for CM10-tag allocations containing validated registry hives. Returns source offsets, optional kernel virtual aliases and hive names, active HiveList membership when the full reciprocal list validates, pool metadata, page-frame source, and explicit limits; pool candidates may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_hivelist",
            "Walk the active Windows registry HiveList and return only hive candidates validated as list members. The scan status reports whether the reciprocal list walk completed; names, file offsets, kernel virtual aliases, and active membership are returned when available. Legacy Windows 7/XP and supported PDB-derived AMD64 layouts are covered; image comparison remains pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_hivescan",
            "Scan Windows pool allocations for validated CMHIVE registry hive candidates, retaining pool metadata and active HiveList membership when available. Pool candidates may be stale or freed; supported layouts and image comparison remain partial.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_getcellroutine",
            "Inspect each recovered registry hive's _HHIVE.GetCellRoutine pointer and compare it with validated loaded kernel-module address ranges. Reports handlers owned by non-kernel modules or absent from the active module map, matching Volatility's suspicious/unresolved behavior. Requires a matching AMD64 kernel PDB; XP x86 and exact function-symbol attribution remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_windows_dump_registry",
            "Export each selected recovered Windows registry hive's base block and stable storage to a new output directory. Optionally filter by hive name and cap the number of hives. Hives with unreadable storage are omitted and reported; volatile storage and transaction-log replay are not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string","description":"New local output directory; it must not already exist"},"hive_name":{"type":"string","description":"Optional case-insensitive substring filter for hive names"},"max_hives":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_registry",
            "Read registry keys on Windows 7 SP1 x64, XP SP3 x86, or AMD64 builds with a matching kernel PDB; PDB-derived cell traversal is validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100. Returns subkeys and named values with registry types, decoded common data, raw hex, last-write FILETIME, hive offsets, per-list status, and page-frame source. Optionally filters hive names and traverses descendants to a bounded max_depth (0 returns only the requested key). Version 5 big-data chains up to 64 KiB are reconstructed with length checks; missing cells, malformed chains, result limits, and depth limits are disclosed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"hive_name":{"type":"string","description":"Optional case-insensitive substring of the recovered hive name"},"key_path":{"type":"string","description":"Optional path relative to the hive root, for example Microsoft\\Windows NT\\CurrentVersion"},"max_depth":{"type":"integer","minimum":0,"maximum":32,"default":0,"description":"Descendant levels to include below the requested key; 0 returns only that key"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_certificates",
            "Enumerate certificate records under the SYSTEM and SOFTWARE Microsoft\\SystemCertificates registry trees. Returns store section, certificate ID, friendly name, blob size, SHA-256, hive source, and optional exported .crt path. The certificate blob is exported through output_directory; issuer, validity, and trust-chain analysis are not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"output_directory":{"type":"string","description":"Optional directory for exclusively created certificate blobs"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_amcache",
            "Read Windows Amcache entries from the in-memory registry hive using MAE's validated registry traversal. Checks Windows 8 File/Programs and Windows 10 InventoryApplication/InventoryApplicationFile/InventoryDriverBinary branches, returning service/program/file fields, SHA-1 values, times, raw registry value data, hive and key evidence, and partial status when branches cannot be fully read. It does not prove that a listed file executed.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_scheduled_tasks",
            "Recover task paths and GUID-linked TaskCache values. Decodes executable, COM-handler, email, and message-box actions, common trigger fields, and DynamicInfo timestamps when bounded structures validate. Returns raw registry values, offsets, and per-task decode diagnostics; some trigger variants, task XML cross-checking, and full Volatility schema parity remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_sessions",
            "List Windows processes with recovered session IDs, SESSIONNAME, USERNAME/USERDOMAIN, and process creation times. Uses the validated active EPROCESS list and resolves session IDs through _EPROCESS.Session into _MM_SESSION_SPACE.SessionId, including the documented Windows 11 24H2 offset-8 fallback. Returns field-level diagnostics and limitations; GUI session enumeration is not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_windowstations",
            "Scan Windows 7 SP1 x64 Wind-tagged GUI pool allocations using identity-matched win32k tagWINDOWSTATION layout data. Returns mapped station addresses, object-header names, session IDs, pool candidate counts, and scan diagnostics. Uses PID 4 page tables, so stations in other sessions remain outside this partial view; pool candidates may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_desktops",
            "Traverse Windows 7 SP1 x64 window-station desktop lists and each desktop's PtiList using identity-matched win32k layouts. Reports desktop name, session, station, and owning recovered process. Uses PID 4 page tables and preserves partial status; other sessions and pool-only desktop candidates remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_deskscan",
            "Scan Windows 7 SP1 x64 Desk-tagged pool allocations using identity-matched win32k layouts. Returns desktop and parent station names, session IDs, the first recovered desktop-thread owner, source offsets, pool counts, and diagnostics. It inspects PID 4 mappings only; candidates can be stale or freed, and other sessions remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_windows",
            "Enumerate Windows 7 SP1 x64 GUI windows by station and desktop using identity-matched win32k layouts. Reports bounded title, window procedure, source address, and the recovered owning process for windows found through the desktop window tree. Uses PID 4 mappings, so other sessions remain outside this partial view.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_screenshot",
            "Write one labeled RGB PNG pseudo-screenshot for each recovered Windows desktop. Visible window and client rectangles are drawn with titles; the result is a layout drawing, not application framebuffer pixels. Supports Windows 7 SP1 x64 using the matching win32k PDB.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string"},"max_desktops":{"type":"integer","minimum":1,"maximum":4096,"default":4096}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_wintree",
            "Return the Windows 7 SP1 x64 GUI window walk with parent window addresses and tree depths, alongside titles and recovered process attribution. Uses the same identity-matched win32k layouts and PID 4 mapping limits as mae_windows_windows; other sessions remain outside this partial view.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_gui_sessions",
            "Group Windows 7 SP1 x64 window stations and desktop-thread owners by recovered session ID. This partial GUI inventory uses PID 4 mappings; it does not enumerate _MM_SESSION_SPACE fields, paged-pool ranges, session images, or every process in each session.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_sockscan",
            "Scan supported Windows XP SP2/SP3 x86 pool allocations for TCPA socket address objects. Returns local address, port, protocol, PID, creation time, and source offsets.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_joblinks",
            "Enumerate Windows EJOB objects referenced by active processes and traverse each EJOB ProcessListHead using identity-matched AMD64 PDB layouts. Returns job session/count fields when readable, member rows, list validation status, and diagnostics. Requires PID 4 page tables and complete _EPROCESS/_EJOB layouts; process session IDs, image paths, and image comparison are not included. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_callbacks",
            "List AMD64 Windows image/thread/process notification routines, linked bugcheck and registry registrations, and IoFs/IoSh/Cbrb/DbCb/Pnp pool callbacks from an identity-matched kernel PDB. Returns callback address, source file/physical offset for pool rows, owning loaded module and exact PDB symbol when available, pool scan counts, registration detail, and diagnostics. Pool allocations may be stale or freed; x86 and image comparison are pending. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_services",
            "Scan services.exe memory on Windows 7 SP1 x64, XP SP3 x86, or the validated PDB-derived Windows 10 build 19041 and Windows 11 24H2 build 26100 paths for service records, and read service settings from the SYSTEM hive's selected ControlSet when available. Returns SCM state/PID/binary paths plus registry DisplayName, ImagePath, ServiceDll, ObjectName, start/type values, active control set, and separate registry coverage status. Missing or unreadable SYSTEM hives do not remove SCM records. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_service_sids",
            "Derive NT SERVICE SIDs from service names under the active SYSTEM control set using Volatility's SHA-1 service-name encoding. Returns service names, SIDs, registry paths, and available display/image paths. Coverage depends on the supported service registry traversal; unlike Volatility, MAE does not filter names from its bundled known-service SID database.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_auditpol",
            "Decode Windows audit policy settings from SECURITY\\Policy\\PolAdtEv on Windows 7 SP1 x64 or XP SP3 x86. Returns each audit category, success/failure mode, raw policy bytes, registry cell evidence, policy status, and broader registry scan status. Configured auditing does not prove that events were generated or retained.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_privileges",
            "Recover process primary-token privileges using Windows 7 SP1 x64 and XP SP3 x86 fixed layouts or a matching AMD64 kernel PDB. Returns each named privilege LUID and its Present, Enabled, and EnabledByDefault state, plus process/token addresses, source offset, active-list membership, and per-process partial diagnostics. Optionally filter by PID; XP PAE mode is validated through the KPCR self pointer. Token state does not establish thread-effective state or prove a privilege was exercised.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_sids",
            "Recover process primary-token user and group SIDs using Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed layouts or a matching AMD64 kernel PDB. Returns canonical SID strings, recognized well-known/domain RID names, SOFTWARE ProfileList user names and SYSTEM service names when available, both lookup statuses, raw group attributes and decoded flags, token/process addresses, token-reference source and file offset, active-list membership, per-process diagnostics, and result limits. XP PAE mode is validated through the KPCR self pointer. If a candidate has no recovered EPROCESS virtual address, its validated candidate file offset can supply the token fast reference. Custom group names may remain unresolved; thread impersonation tokens may differ from the process primary token.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_shutdown_time",
            "Read the active SYSTEM control set's Control\\Windows\\ShutdownTime value on Windows 7 SP1 x64, XP SP3 x86, or the validated Windows 11 24H2 build 26100 registry path. Returns the decoded FILETIME, raw registry bytes, key last-write time, control-set selection and evidence. The value does not prove a clean shutdown.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_atoms",
            "Scan Windows 7 SP1 x64 or XP SP3 x86 AtmT pool allocations for string atom tables. Returns table and entry addresses, atom IDs, names, reference counts, handle indexes, pinned state, pool-scan coverage, and limits. XP entries are read through process page tables that map session space; session/window-station names and process-to-session attribution are not recovered. Pool candidates may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_gahti",
            "Scan the Windows 7 SP1 x64 win32k.sys .rdata section through PID 4 page tables, using the image-matched win32k PDB for tagHANDLETYPEINFO offsets. Returns 22 USER handle-type entries with allocation tags, destroy-routine addresses, flags, candidate address, and explicit coverage diagnostics. This inventories handle-type metadata; it does not validate individual USER handles.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_userhandles",
            "Enumerate Windows 7 SP1 x64 USER handles from the session-zero win32k shared handle table. Uses the identity-matched win32k PDB for tagSHAREDINFO, tagSERVERINFO, and _HANDLEENTRY layouts; returns handle IDs, types, flags, object pointers, and owner pointers. Supports an optional type name/index filter and free-handle inclusion. Thread/process owner resolution and other sessions remain unsupported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"type":{"type":"string","description":"Optional USER handle type name or numeric index"},"include_free":{"type":"boolean","default":false},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_clipboard",
            "Recover Windows 7 SP1 x64 clipboard formats and bounded data by linking window-station tagCLIP entries to identity-matched tagCLIPDATA USER handles. Returns format IDs, station names, data length, SHA-256, Base64 bytes, and decoded text for supported text formats. Session-zero GUI mappings only; larger, unreadable, or unmatched data is labeled explicitly.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_gditimers",
            "Enumerate Windows 7 SP1 x64 session-zero TYPE_TIMER USER handles and decode tagTIMER IDs, rates, countdowns, callback addresses, GUI-thread pointers, and recovered process owners using identity-matched win32k PDB layouts. Other sessions, thread-ID resolution, freed timers, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_eventhooks",
            "Enumerate Windows 7 SP1 x64 session-zero TYPE_WINEVENTHOOK handles. Decodes target event ranges, flags, offPfn callback offsets, target process/thread IDs, module indexes, and recovered owner thread/process IDs through identity-matched win32k and kernel PDB layouts. Other sessions and global atom module names remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_messagehooks",
            "Traverse Windows 7 SP1 x64 desktop and thread fsHooks/aphkStart arrays using the identity-matched win32k PDB. Returns hook types, object addresses, flags, offPfn callback offsets, module indexes, desktop/session context, and recovered thread/process owners. Session-zero mappings only; ihmod-to-DLL translation and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_editbox",
            "Recover Windows 7 SP1 x64 Edit and ListBox controls by resolving window class atoms and reading the Volatility COMCTL layouts through each owning process page table. Returns edit text, password-control metadata and supported legacy decoding, undo text, listbox items, selection/caret state, and bounded content digests. Session-zero GUI mappings and uniquely resolved class atoms only.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_atomscan",
            "Volatility 2 AtomScan-compatible entry point. Scan supported Windows kernel pools for AtmT string atom tables. Returns table/entry addresses, atom IDs and names, reference counts, pool coverage, and limits. The current implementation does not recover session or window-station associations.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_atoms",
            "Volatility 2 Atoms-compatible entry point. Enumerate supported AtmT atom-table pool candidates and string entries. Session and window-station association and tables not recovered by the bounded pool scan are not included.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_bigpools",
            "Enumerate Windows big-page pool allocations from PoolBigPageTable using an image-matched AMD64 PDB and PID 4 page tables. Returns allocation address, four-byte tag, pool type when described, allocation size, free/allocated status, and table bounds. Optionally filter by comma-separated tags or include freed entries. Counts are capped at one million entries and 64 MiB of table data. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"tags":{"type":"array","items":{"type":"string","minLength":4,"maxLength":4},"description":"Optional four-byte pool tags"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"include_free":{"type":"boolean","default":false},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_bigpagepools",
            "Volatility 2 compatible name for Windows big-page pool enumeration. Enumerates allocated and freed entries from PoolBigPageTable using an image-matched AMD64 PDB and PID 4 page tables. Optionally filter by comma-separated pool tags. x86 and legacy profile-based table discovery are not implemented. A supplied PDB is used only after CodeView identity verification.",
            json!({"type":"object","properties":{"path":{"type":"string"},"tags":{"type":"array","items":{"type":"string","minLength":4,"maxLength":4},"description":"Optional four-byte pool tags"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_bioskbd",
            "Read queued keyboard events from the legacy physical BIOS Data Area. Returns the captured shift flags, ASCII values, scan codes, and physical addresses after validating BIOS ring-buffer pointers. This does not recover consumed Windows input and the buffer may be absent on UEFI systems.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a physical memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_ob_header_cookie",
            "Read nt!ObHeaderCookie from the image-matched AMD64 kernel PDB and validated System page tables. Returns the one-byte cookie and its kernel virtual address; it does not validate object headers or type indices.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a Windows memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_mbrscan",
            "Scan captured memory bytes for potential 0x55aa Master Boot Records with nonzero boot code. Returns disk signatures, boot-code and full-MBR SHA-256 hashes, four partition records, physical offsets when mapped, and candidate bounds. A candidate does not prove the disk was booted; boot-code disassembly is not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_candidates":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_memory_regions",
            "Walk Windows 7/XP fixed VAD layouts or AMD64 VAD layouts derived from the matching kernel PDB. Returns virtual ranges, protection/commit data, parent VAD pointers, mapped file names when readable, and per-process tree validation. Optionally filter by PID or a virtual address to return only its containing VAD. VAD metadata does not establish that every region page is resident in the capture.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"address":{"type":"string","description":"Optional decimal or 0x-prefixed virtual address; returns only its containing VAD"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_vad_walk",
            "Walk supported Windows process VAD trees and return each node's address, masked parent, left/right child pointers, computed depth, start/end range, and pool tag. Depth is reported as unavailable when a parent is missing or the recovered parent chain is cyclic. Optionally filter by PID. Supports Windows 7/XP fixed layouts and AMD64 layouts described by a matching kernel PDB; incomplete tree walks remain explicit.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_memmap",
            "Map Windows process address spaces to physical page frames and source-image offsets. Supports present/transition PTEs, large pages, AMD64, and XP x86 PAE/non-PAE. An optional existing output directory writes bounded per-process dumps and returns virtual-to-file offset manifests, missing ranges, and SHA-256 hashes.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":100000},"dump_directory":{"type":"string","description":"Optional existing directory for new per-process dump files"},"max_dump_bytes_per_process":{"type":"integer","minimum":1,"maximum":2147483648u64,"default":2147483648u64}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_strings",
            "Extract printable strings from captured Windows memory and reverse-map captured physical pages through process and kernel page tables. Optionally accept decimal offsets from a strings -t d output file. Supports ASCII, UTF-16LE, PID filters, and bounded results. Uncaptured pages remain unattributed; kernel aliases are not labeled by module.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"strings_file":{"type":"string","description":"Optional strings -t d output file; when set, map its decimal offsets instead of scanning image bytes"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"min_chars":{"type":"integer","minimum":2,"maximum":1024,"default":8},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"ascii":{"type":"boolean","default":true},"utf16le":{"type":"boolean","default":true}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_vad_dump",
            "Export one recovered process VAD. Supply PID, decimal or 0x-prefixed VAD start address, and a new output directory. Supports Windows 7 SP1 x64, XP SP3 x86, and supported AMD64 PDB layouts. Each VAD is limited to 1 GiB; unavailable pages are zero-filled and reported with the output hash.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"start":{"type":"string","description":"Decimal or 0x-prefixed hexadecimal VAD start address"},"output_directory":{"type":"string"},"max_vad_size":{"type":"integer","minimum":1,"maximum":1073741824,"default":1073741824}},"required":["path","pid","start","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_dumpfiles",
            "Export committed named file-backed process VADs and resident DataSectionObject/ImageSectionObject pages found through PDB-described ControlArea/Subsection/MMPTE chains. Reports output paths, file offsets, hashes, and unavailable pages. Verified PDB-derived AMD64 layouts only; SharedCacheMap/VACB views, fixed/x86 layouts, and unmapped content remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string"},"max_vads":{"type":"integer","minimum":1,"maximum":10000,"default":256},"max_vad_size":{"type":"integer","minimum":1,"maximum":1073741824,"default":1073741824}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_vadregexscan",
            "Search readable Windows process VADs with a Rust byte regular expression. Returns process IDs, virtual match addresses, region bounds, clipped context, per-process scan coverage, and unreadable or oversized-range diagnostics. Scans readable runs in partially unreadable VADs; ranges beyond the per-VAD byte bound are skipped, and total work is capped at 1 GiB per image.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"pattern":{"type":"string","description":"Rust byte-regex pattern"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_region_bytes":{"type":"integer","minimum":4096,"maximum":67108864,"default":67108864},"context_limit":{"type":"integer","minimum":1,"maximum":1048576,"default":128},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","pattern"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_vadyarascan",
            "Compile YARA rules with YARA-X and scan readable Windows process VADs through supported x86/x64 page tables. Returns PID, parent PID, process name, creation time, session ID, active thread count, rule/pattern, virtual address, per-process scan coverage, and diagnostics. VAD contents are read in bounded chunks, including VADs larger than 64 MiB; readable runs in partially unreadable VADs are scanned, and total work is capped at 1 GiB per image.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"rules":{"type":"string","description":"YARA rule source"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000},"overlap":{"type":"integer","minimum":1,"maximum":16777216,"default":1048576},"timeout_ms":{"type":"integer","minimum":1,"maximum":600000,"default":30000}},"required":["path","rules"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_ssdt",
            "Enumerate the native AMD64 KiServiceTable using an image-matched kernel PDB and PID 4 page tables. Returns service index, resolved function address, loaded kernel module owner, and exact kernel PDB function name where available. The Win32k shadow table, x86 tables, and per-driver PDB names are not included.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":4096,"default":4096}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_unloaded_modules",
            "Recover historical unloaded kernel-module names, address ranges, and FILETIME values from MmUnloadedDrivers using an image-matched AMD64 PDB and PID 4 page tables. Counts above 1,024 are clamped as smeared data. x86 layouts and image comparison are not implemented.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":1024,"default":1024}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_kpcrs",
            "Enumerate active AMD64 KPCR/PRCB addresses through KiProcessorBlock using _KPCR and _KPRCB layouts from an image-matched kernel PDB and PID 4 page tables. When described by the PDB, returns KdVersionBlock, IDT/GDT bases, processor number, and current/idle/next thread pointers. This does not scan for orphaned KPCRs; the processor count is capped at 256, and x86 layouts and image comparison are pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":256,"default":256}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_timers",
            "Enumerate AMD64 per-CPU timer-table entries using an image-matched kernel PDB and validated KPCRs. Returns due time, period, signaled state, DPC routine, loaded-module attribution, and bounded list-integrity diagnostics. Pre-Windows 7 timer-table layouts, x86 layouts, and image comparison are not implemented.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":250000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_symlinkscan",
            "Scan Symb and Symβ Windows kernel pool allocations for symbolic-link objects, validating object type through ObHeaderCookie and ObTypeIndexTable. Returns object name, target, pool offsets, and creation time when readable. Currently limited to validated AMD64 PDB layouts for Windows 10 build 19041 and Windows 11 build 26100; other builds return incomplete.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_malfind",
            "Scan Windows 7/XP fixed process VAD layouts or AMD64 VAD layouts derived from the matching kernel PDB using Volatility-style RWX and dirty executable-page heuristics. Returns process/VAD addresses, evidence type and dirty page, protection, private/committed metadata, a bounded 64-byte sample, sample notes, x86/x64 disassembly, possible wiped-PE-header evidence, optional per-candidate VAD dumps, page-frame source, and incomplete checks. Dirty-bit and nonzero-content scans are capped at 65,536 pages per VAD; dumps are capped at 1 GiB each and never overwrite existing files. This heuristic flags investigation candidates and does not prove malicious injection.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"dump_directory":{"type":"string","description":"Optional directory for candidate VAD dumps; existing filenames are never overwritten"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_network",
            "Scan Windows 7 SP1 x64 pools, Windows XP SP3 x86 legacy TCPT/TCPA pools, or the validated Windows 11 24H2 build 26100 TCP/IP pool path for TCP/UDP endpoints. Returns endpoints, ports, connection states when available, owner PID/name, pool offsets, and scan limits. Supported XP rows are checked against active tcpip.sys tables; unresolved checks report diagnostics, and any pool row may be stale.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional owner process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_netscan",
            "Volatility-compatible alias for bounded Windows TCP/UDP pool scanning. Supports Windows 7 SP1 x64, XP SP3 x86, and Windows 11 24H2 build 26100 paths; output includes stale pool candidates when validated. Windows 7 x64 results were image-compared with Volatility 2 netscan on the supplied corpus image; broader Volatility 3 parity remains pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional owner process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_netstat",
            "Volatility-compatible alias for Windows network extraction. XP SP3 x86 actively checks recovered TCP endpoints against tcpip.sys connection and address-object tables; Windows 7 and Windows 11 currently use the pool-scan path. This is partial NetStat parity; image comparison with Volatility 3 is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional owner process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_connections",
            "Recover active Windows XP SP3 x86 TCP connections by intersecting TCPT pool records with the live tcpip.sys connection table, following Volatility 2 connections semantics. Other Windows layouts return blocked with the selected layout.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_connscan",
            "Scan Windows XP SP3 x86 memory for structurally validated legacy TCPT TCP connection pool records, following Volatility 2 connscan semantics. MAE retains active-table membership as additional evidence; other Windows layouts return blocked.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_threads",
            "Return Linux process/thread rows from verified active process leaders and profile-described thread-group lists. Includes process and thread IDs/names/offsets, user/kernel/leader classification when task_struct.flags is available, leader UID/GID/EUID, and legacy thread_info.addr_limit values for pre-5.10 kernels when physical offsets are available. Kernel-thread-group traversal and image comparison remain pending; incomplete thread-list walks retain diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_processes",
            "Recover Linux task_struct candidates using exact-release symbols, plus a process_groups view grouped by TGID with recovered leaders, thread IDs, and active-list counts. Includes raw UID/GID and real/effective/saved/filesystem IDs plus profile-sized inheritable, permitted, effective, bounding, and ambient capability sets when available; capability names are decoded from their raw masks. Also returns parent PIDs and kernel virtual addresses from supported x86/x86_64 init_task.tasks walks; partial scans preserve validated entries and mark other membership unknown.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}} ,"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pslist",
            "Volatility-style Linux pslist view of task_struct entries verified in init_task.tasks. Returns virtual and file offsets, physical DTB when mm_struct.pgd resolves, PID/TID/PPID, comm, UID/GID/EUID/EGID, active status, and creation_time when an eight-byte nanosecond task start field and root boot time are available. Optional pids filters leaders; threads follows profile-described thread_group or signal.thread_head lists to include user threads; decorate_comm labels user/kernel threads when task_struct.flags is available. Set dump=true and provide an existing output_directory to reconstruct selected main executables with missing-page reports.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pids":{"type":"array","items":{"type":"integer","minimum":0,"maximum":4294967295u64}},"threads":{"type":"boolean","default":false},"decorate_comm":{"type":"boolean","default":false},"dump":{"type":"boolean","default":false},"output_directory":{"type":"string","description":"Existing directory for executable reconstruction; required when dump is true"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_psscan",
            "Scan Linux physical memory for profile-resolved task_struct.sched_class pointers, then validate candidate task_structs and apply Volatility's PID and exit_state filters. Returns scan source/status, physical and file offsets, PID/TID/PPID, comm, exit state, and active-list evidence. Falls back to MAE's aligned task scan with an explicit unsupported signature-scan status when matching symbols or layouts are unavailable; profile coverage and image comparison remain partial.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pids":{"type":"array","items":{"type":"integer","minimum":0,"maximum":4294967295u64},"description":"Optional PID/TGID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pslist_cache",
            "Enumerate Linux task_struct objects from the legacy SLAB cache, with optional PID filtering and optional inclusion of unallocated objects. Returns virtual offsets, PID/TID/PPID, comm, allocation status, and independently known active-list membership. SLUB cache enumeration and broader image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pids":{"type":"array","items":{"type":"integer","minimum":0,"maximum":4294967295u64}},"unallocated":{"type":"boolean","default":false,"description":"Include free objects from partial and free slabs"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_capabilities",
            "List profile-described Linux capability sets for recovered tasks, including name, TID, TGID, PPID, EUID, inheritable, permitted, effective, bounding, and ambient sets. Accepts an optional PID array and result bound. Missing sets remain null when unavailable from the profile or captured credential structure.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pids":{"type":"array","items":{"type":"integer","minimum":0},"description":"Optional task IDs to include"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_strings",
            "Extract printable strings from captured Linux image bytes and map their physical pages back to profile-derived process virtual addresses. Returns file/physical offsets, PID, process name, virtual address, encoding, diagnostics, and limits. Only captured process user mappings are attributed; kernel/module mappings and uncaptured pages remain outside this implementation.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"min_chars":{"type":"integer","minimum":2,"maximum":1024,"default":8},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"encoding":{"type":"string","enum":["ascii","utf16le","both"],"default":"both"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_iomem",
            "Recover the profile-described Linux I/O resource tree, including the iomem_resource root row (Volatility 3 default). Set volatility2: true to omit that root row for Volatility 2-style output. Returns start/end addresses, profile source, and bounded cycle/read diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"volatility2":{"type":"boolean","default":false,"description":"Omit the iomem_resource root row for Volatility 2-style output"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_svc_diff",
            "Compare in-memory services.exe records with service keys in the active SYSTEM control set. Reports names found only in memory or registry and differences in available binary path, service type, and start type. Path comparison normalizes case, slash direction, and surrounding quotes but does not expand environment variables. Differences are review leads, not proof of hidden or malicious services.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_network_interfaces",
            "Recover Linux namespace-scoped network interfaces, link flags, MAC addresses, qdisc details, and IPv4/IPv6 addresses from exact-release ISF layouts. Reports bounded list/read diagnostics; the current traversal requires x86_64 page-table and KASLR resolution, and profile-dependent fields remain unavailable when absent.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_boottime",
            "Recover Linux boot time from the exact-release tk_core timekeeper using offs_real minus offs_boot. When task and time_namespace ISF layouts are available, returns one adjusted boot time per distinct time namespace, matching the Volatility view. Currently supports x86_64 ISFs with captured kernel page-table/KASLR resolution; image comparison is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_kthreads",
            "Recover Linux task candidates with task_struct.mm == NULL and kthread.threadfn handler addresses. Returns active-list membership, exact core/module symbol matches, containing module function matches when ELF sizes are available, validated module core-range attribution, and read diagnostics. Uses x86 and x86_64 exact-release ISF or DWARF layouts; module symbol scans are capped at 4,096 entries and image comparison with Volatility is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_kallsyms",
            "Enumerate Linux core, loaded-module, ftrace, and BPF symbols from x86 or x86_64 exact-release ISFs. Returns symbol type descriptions when the type is recognized. Select sources with core, modules, ftrace, and bpf; if all are omitted or false, all four are included. max_results is applied independently to each selected source. Module type/export fields may be null when profile tables are unavailable, and older BPF entries may lack a name.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"core":{"type":"boolean","default":false},"modules":{"type":"boolean","default":false},"ftrace":{"type":"boolean","default":false},"bpf":{"type":"boolean","default":false}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_vmcoreinfo",
            "Scan image bytes for VMCOREINFO ELF notes, validate the note header and OSRELEASE tag, and return parsed key/value entries with file offsets. Output offsets are file offsets and do not match Volatility's translated-layer offsets for every image format.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_entries":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_elfs",
            "List Linux process VMAs whose first four bytes are ELF magic, returning VMA bounds/path and available PT_LOAD, SONAME, and DT_NEEDED metadata. An optional dump_directory reconstructs each readable image from PT_LOAD mappings and reports output paths, hashes, missing ranges, and limitations. Exact profile/page-table support remains required.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"dump_directory":{"type":"string","description":"Optional existing directory for reconstructed ELF images; existing files are never overwritten"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_regex_scan",
            "Scan mapped image bytes using Rust byte-regex syntax. Returns match offsets, physical addresses when known, full match length, UTF-8-lossy text, and bounded hex context. Look-around and backreferences are not supported, and matches cannot cross memory-region boundaries.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pattern":{"type":"string"},"max_size":{"type":"integer","minimum":1,"maximum":1048576,"default":128,"description":"Maximum returned bytes per match"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","pattern"],"additionalProperties":false}),
        ),
        tool(
            "mae_patcher",
            "Parse a Volatility pagescan XML patch file and scan mapped 4 KiB pages for its byte constraints. Returns the first matching page for each rule and read-only previews containing original and replacement bytes; the source image is never modified. Supports at most 20 million pages by default, 16 MiB XML, 4096 rules, and page-contained terms. Applying patches or writing a patched image is not implemented.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"patch_file":{"type":"string","description":"Absolute path to the pagescan XML patch file"},"max_pages":{"type":"integer","minimum":1,"maximum":100000000,"default":20000000}},"required":["path","patch_file"],"additionalProperties":false}),
        ),
        tool(
            "mae_yara_scan",
            "Compile a YARA source string with YARA-X and scan mapped memory-image chunks. Returns rule, pattern, image offset, physical address when known, and matched length. This scans image-memory chunks rather than OS-specific process VMA layers; chunk-boundary matches require sufficient overlap, and timeout applies per chunk.",
            json!({"type":"object","properties":{"path":{"type":"string"},"rules":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000},"overlap":{"type":"integer","minimum":1,"maximum":16777216,"default":1048576},"timeout_ms":{"type":"integer","minimum":1,"maximum":600000,"default":30000}},"required":["path","rules"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_vmaregexscan",
            "Scan Linux process VMAs through recovered x86/x86_64 user page tables using Rust byte-regex syntax. Returns process IDs, virtual match addresses, bounded context, and per-process scan diagnostics. Look-around and backreferences are unsupported; VMAs larger than 64 MiB are marked incomplete.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pattern":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_size":{"type":"integer","minimum":1,"maximum":1048576,"default":128},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","pattern"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_vmayarascan",
            "Compile YARA rules with YARA-X and scan Linux process VMAs through exact-profile x86/x86_64 page tables. Returns PID, rule/pattern, virtual address, per-process scan coverage and diagnostics. Readable runs in partially unreadable VMAs are scanned separately; VMAs larger than 64 MiB are skipped as incomplete. Chunk-boundary matches require sufficient overlap, and timeout applies per chunk.",
            json!({"type":"object","properties":{"path":{"type":"string"},"rules":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000},"overlap":{"type":"integer","minimum":1,"maximum":16777216,"default":1048576},"timeout_ms":{"type":"integer","minimum":1,"maximum":600000,"default":30000}},"required":["path","rules"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_library_list",
            "Recover Linux loader-reported libraries by parsing ELF program headers, finding DT_PLTGOT, and walking the process link_map chain through user page tables. Returns PID, load address, link-map address, and path. The loader chain may be incomplete when user pages are absent; output has not yet been image-compared with Volatility.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_plthook",
            "Inspect little-endian ELF32/ELF64 PLT jump-slot relocations and report GOT pointers outside the ELF, main executable, or loaded transitive DT_NEEDED/SONAME dependency closure. Findings are review leads; other architectures and relocation types are not checked.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_apihooks",
            "Inspect resolved x86/x86_64 Linux PLT targets for direct JMP/CALL, MOV-immediate/JMP, or PUSH/RET redirects into a different process mapping. This is a bounded user-mode API hook scan; findings are leads for review.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_librarydump",
            "Rebuild loaded ELF images from process PT_LOAD mappings into new files in an existing output_directory. Unreadable 4 KiB chunks are zero-filled and reported in missing_ranges; outputs are partial when any range is unreadable. Supports an optional PID filter and result limit.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string","description":"Existing directory for reconstructed ELF images"},"pid":{"type":"integer","minimum":1,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_procdump",
            "Rebuild each selected process's main executable from its mm_struct.start_code mapping and ELF PT_LOAD segments. Unreadable 4 KiB chunks are zero-filled and reported in missing_ranges. Writes new files into an existing output_directory.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string"},"pid":{"type":"integer","minimum":1,"description":"Optional PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_ldrmodules",
            "Compare ELF mappings found at process VMA starts with dynamic-loader link_map entries, matched by process and load address. Returns both membership flags, paths, active-task state, and diagnostics. View differences are review leads rather than proof of concealed modules.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_ptrace",
            "Inspect active Linux tasks for ptrace relationships using task_struct.ptrace, parent, ptraced, and ptrace_entry fields from the exact profile. Returns tracer and tracee TIDs, raw flags, and diagnostics. Requires a complete active-task walk for complete coverage; image comparison with Volatility is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pidhashtable",
            "Enumerate tasks from the profile-described XArray IDR in init_pid_ns or the legacy pid_hash/pidhash_shift table. Reports implementation, task offsets, PID/TID, parent PID, group-leader address when available, comm, and active-list membership. Radix-tree IDRs and nested PID namespaces are not covered; the legacy bucket array must be directly mapped.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_psxview",
            "Compare Linux task_struct candidates with active task-list membership, the initial PID namespace XArray IDR or supported legacy pid_hash table, allocated task_struct objects in the legacy SLAB cache, active-task parent pointers, thread-group leader pointers from the PID table, and scheduler-pointer psscan candidates. Reports rows by task address and preserves unknown membership when a walk is incomplete. SLUB caches, radix-tree PID tables, and other psxview sources remain unsupported or non-equivalent; absent candidates are not proof of concealment.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_creds",
            "Group active Linux tasks that share the same credential object using exact-profile task_struct.cred and cred layouts. Shared credentials can be normal for threads or deliberately shared processes; the result is not by itself evidence of compromise.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_malfind",
            "Find active Linux process mappings flagged by Volatility's RWX, anonymous RX, or executable dirty-page checks. Returns mapping bounds, evidence type, up to 64 bytes of hex preview, up to 12 x86/x64 instructions decoded using the matched profile width, and optional streamed VMA/page dumps with SHA-256 and read-status manifests. Unavailable dump pages are zero-filled and reported; image comparison remains pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"dump_directory":{"type":"string","description":"Optional directory for suspicious mapping dumps; existing filenames are not overwritten"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_idt",
            "Read the Linux IDT's first 20 exception gates plus vector 128, decode handler addresses, resolve exact core symbols, attribute unique validated module ranges, and resolve profile-described Elf32_Sym/Elf64_Sym module names when available. Supports x86 and x86_64; unresolved handlers are not by themselves proof of hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_syscall",
            "Read Linux sys_call_table and optional ia32_sys_call_table, infer bounded table lengths from exact-profile metadata and neighboring symbols, resolve exact core kernel symbols, extract syscall names from matching captured unistd headers when resident with handler-symbol inference as a fallback, attribute unresolved handlers to validated visible or unlisted module core ranges, and resolve exact module kallsyms matches when the matched profile and memory support them. Unlisted module candidates may be stale. x86 kernels, non-exact core function addresses, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_evt_arm",
            "Check the 32-bit ARM high-vector SWI LDR-PC instruction and literal against vector_swi, then scan vector_swi for the syscall-table ADD signature. Uses bounded physical memory reads and conventional ARM linear-map offsets; LPAE, VBAR relocation, KASLR, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_syscall_arm",
            "Derive the 32-bit ARM syscall count from vector_swi, locate sys_call_table through supported linear-map offsets, and compare non-null handlers with exact-profile symbols. LPAE, KASLR, incomplete symbol sets, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_tty",
            "Inspect x86 and x86_64 Linux TTY line-discipline receive_buf callbacks. Resolves exact core symbols, validated module core ranges, and profile-described module kallsyms names where available; symbol scans are capped at 4,096 entries per module. Out-of-range callbacks are review candidates only after a complete active-module walk and are not proof of hooking. Returns TTY/device names, callback addresses, attribution, and diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_tracepoints",
            "Inspect the exact-profile Linux tracepoint linker section, decode native pointer or PREL32 entries, and report attached probe callback addresses, module core-range attribution, and profile-described Elf32_Sym/Elf64_Sym module names when readable. Supports x86 and x86_64 ISFs with tracepoint structure layouts; core function symbol lookup and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":250000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_ftrace",
            "Inspect the exact-profile Linux ftrace_ops_list and each operation's function-filter hash. Returns callback addresses, decoded flags, filtered hook addresses, exact core-symbol matches, module-range attribution, and profile-described Elf32_Sym/Elf64_Sym module names when readable. Supports x86 and x86_64 ISFs with ftrace structure layouts; unfiltered hooks, non-exact core function addresses, and image comparison are pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_perf_events",
            "Walk exact-profile per-task Linux perf_event_list records and return PMU names and attached BPF program names and addresses. Requires x86_64 task/perf/BPF layouts and validated kernel mappings; image comparison is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":500000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_ebpf",
            "Enumerate resident Linux eBPF programs from the exact-profile prog_idr XArray. Returns addresses, names, BPF tags, and profile-resolved program types where available. Currently supports x86_64 ISF layouts; legacy IDR layouts, detached programs, and image comparison are pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_afinfo",
            "Check initialized members of modern Linux network seq_operations globals against exact core symbols, validated module ranges, and profile-described Elf32_Sym/Elf64_Sym module names when available. Supports x86 and x86_64 newer layouts; unresolved pointers are leads for review, not proof of hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_fops",
            "Inspect file_operations tables referenced by open descriptors and mounted inodes, comparing non-null handlers with relocated kernel text and validated module core ranges, then resolving exact module kallsyms when available. Accepts an optional inode kernel address. procfs/proc-net entry walks and the full kernel slab file cache are not covered; outside-range results are review candidates, not proof of hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"},"inode":{"type":"string","description":"Optional decimal or 0x-prefixed inode kernel address"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_inline_kernel",
            "Disassemble bounded candidate prologues from exact-profile core kallsyms, modern network seq_operations, and syscall table handlers; report direct JMP/CALL, MOV-immediate/JMP, or PUSH/RET redirects outside known core and module text. File_operations, procfs, and protocol pointer collections remain incomplete; findings are review leads.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_hidden_modules",
            "List validated Linux module structure candidates that are absent from the active modules list. Returns module names, memory bounds, validation, and membership evidence. Stale structures can remain in a memory image, so candidates are review leads rather than proof of a loaded hidden module.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_keyboard_notifiers",
            "Walk the x86 and x86_64 Linux keyboard_notifier_list and report notifier/callback addresses, exact core symbols, module-range attribution, and profile-described Elf32_Sym/Elf64_Sym module names when available. Module attribution requires a matching profile and validated unique range; unresolved callbacks are not proof of hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_processes",
            "Recover macOS process records by matching an installed or automatically downloaded, hash-verified kernel ISF to the exact in-image Darwin banner, validating the kernel version and captured BootPML4/IdlePML4 roots, then walking the profile-described allproc list. The validated initial path covers Mavericks 10.9.3 x64; unavailable symbols, incomplete list reads, and result bounds are disclosed. Other macOS releases and additional kernel artifacts are not yet corpus-validated.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_lsmod",
            "Walk the ISF-described macOS kmod_info list and report module record addresses, names, sizes, and load addresses when present. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_lsmod_iokit",
            "Walk XNU's loaded-kext OSArray and report OSKext addresses, kmod_info links, packed versions, and paths. The current class offsets are for Mavericks 10.9.3 x64; the version is returned raw, and other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_notifiers",
            "Walk the Mavericks 10.9.3 x64 gNotifications dictionary and return IOKit notification keys, matching service strings, callbacks, and exact kernel symbol or loaded-kext attribution. UNKNOWN callbacks are not proof of hooking; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_gkextmap",
            "Walk XNU's ISF-described g_kext_map and report mapped ranges, 64-bit Mach-O header checks, and matching linked kmod records. The initial profile path covers Mavericks 10.9.3 x64; unmatched map entries are retained and additional releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_ip_filters",
            "Walk exact-profile IPv4 and IPv6 ipfilter queues and report non-null input, output, and detach callbacks with exact kernel symbol and loaded kext range attribution. UNKNOWN means unresolved, not proof of a hook. The initial profile path covers Mavericks 10.9.3 x64; other layouts and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":24576,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_interest_handlers",
            "Walk the Mavericks 10.9.3 x64 gRegistryRoot IOKit tree and return service names, interest keys, notifier callbacks, and exact kernel symbol or loaded-kext attribution. Unknown callbacks are not proof of hooking; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_kernel_classes",
            "Walk the Mavericks 10.9.3 x64 sAllClassesDict and bounded OSMetaClass vtables, returning class names, vtable entry addresses, and exact kernel symbol or loaded-kext attribution. Other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_moddump",
            "Export loaded kext memory ranges selected by an optional Rust regular expression over module names. Requires an existing output directory. Files are created without overwriting; unreadable pages are zero-filled and recorded, and each dump includes a SHA-256. Dumps are not reconstructed Mach-O files.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_dir":{"type":"string"},"regex":{"type":"string"},"ignore_case":{"type":"boolean","default":false},"max_results":{"type":"integer","minimum":1,"maximum":4096,"default":16},"max_bytes":{"type":"integer","minimum":1,"maximum":268435456,"default":268435456}},"required":["path","output_dir"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_memdump",
            "Export readable user virtual pages for an optional PID filter to new process dump files in an existing output directory. The output concatenates readable pages and returns segments mapping file offsets to virtual addresses, missing ranges, and SHA-256 hashes. Results are bounded per process; this is not a reconstructed executable.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_dir":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_processes":{"type":"integer","minimum":1,"maximum":100000,"default":16},"max_bytes_per_process":{"type":"integer","minimum":1,"maximum":2147483647,"default":536870912}},"required":["path","output_dir"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_devfs",
            "Inspect active-mount character and block device vnodes, resolve their major/minor numbers, read the indexed cdevsw callbacks, and attribute handlers to exact kernel symbols or linked kmods when possible. Callback presence is reported for investigation and is not by itself proof of hooking. Requires matching macOS symbols and captured x86_64 kernel page tables.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_librarydump",
            "Export all dyld-reported 64-bit Mach-O images from selected macOS processes, or attempt one supplied image base in each process. Dumps contain concatenated in-memory segment bytes, SHA-256 hashes, and zero-filled missing-range reports; each image is capped at 512 MiB. Requires exact-banner symbols and captured x86_64 process page tables.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_dir":{"type":"string"},"pid":{"type":"integer","minimum":0},"base":{"type":"string","description":"Optional decimal or 0x-prefixed image base"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path","output_dir"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_procdump",
            "Export the main 64-bit Mach-O image reported first in each selected process's dyld image-info array. Segment bytes are read from process memory, unreadable ranges are zero-filled and recorded, and outputs include a SHA-256. Output is capped at 512 MiB per process. This is concatenated mapped-segment output, not disk-file layout. Requires exact-banner macOS symbols and captured x86_64 process page tables.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_dir":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_processes":{"type":"integer","minimum":1,"maximum":100000,"default":16}},"required":["path","output_dir"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_mounts",
            "Walk the ISF-described macOS mountlist TAILQ and report active mount device, mount point, and filesystem type records. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":4096,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_sysctl",
            "Walk the ISF-described macOS sysctl OID tree and report each name, number, permissions, handler address, control type, and supported basic value. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; handler module/symbol attribution, other releases, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_kauth",
            "Walk the ISF-described kauth_scopes TAILQ and each scope's fixed-size local listener array. Returns scope identifiers, callback and idata addresses, plus active listener records. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; callback module/symbol attribution and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_scopes":{"type":"integer","minimum":1,"maximum":4096,"default":4096},"max_listeners":{"type":"integer","minimum":1,"maximum":61440,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_kevents",
            "Walk profile-described macOS per-process fd_knlist, fd_knhash, and p_klist collections, reporting recognized kqueue filters and vnode/proc/timer context flags. Accepts an optional process ID. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. Additional releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_threads",
            "Walk each active macOS process task's ISF-described thread queue. Returns thread addresses, IDs, states, priorities, continuation addresses, and kernel stacks. Accepts an optional PID filter and result bound. Requires exact-banner x86_64 macOS symbols; start times, user stack mappings, registers, and continuation symbol attribution remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_tasks",
            "Walk the exact-profile global macOS tasks queue and report each task's linked BSD process ID, parent ID, UID, GID, name, and kernel addresses. List links and bounds are validated. Requires exact-banner x86_64 symbols; tasks without BSD process records and other releases remain outside the current profile path.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_psxview",
            "Compare active BSD process records from allproc, the global tasks queue, PID hash, process-group hash, and session-leader views, showing visibility by source and record metadata conflicts. One-view entries are cross-view review leads, not proof of concealment. Other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_pid_hash",
            "Walk every ISF-described pidhashtbl bucket and proc.p_hash chain, reporting process addresses, PIDs, names, and bucket indexes with cycle and list bounds. The initial profile path supports Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_pgrp_hash",
            "Walk the ISF-described process-group hash buckets, pgrp hash chains, and each group's linked proc members. Reports process IDs, process-group IDs, names, and bucket indexes with cycle and count bounds. The initial Mavericks 10.9.3 x64 profile is supported; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_sessions",
            "Walk sesshashtbl buckets and session.s_hash chains, reporting session IDs, login names, and leader process IDs and names. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_orphan_threads",
            "Classify non-null continuation addresses for active macOS process threads against validated kernel core text, recovered loaded-kext ranges, and their process vm_map ranges. Reports each address with its mapping and OK or UNKNOWN status. Requires exact-banner x86_64 symbols; backing paths, detached threads, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_lsof",
            "List active macOS process file descriptors and recover vnode paths, rendering other recognized descriptor types by kind. Accepts an optional process ID and result bound. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_list_files",
            "Enumerate files reachable from active macOS mount vnode lists and resolve parent paths with cycle bounds. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dump_file",
            "Export resident cached pages for a vnode address returned by mae_macos_list_files. File offsets are preserved; missing cache pages are zero-filled and listed. Output is created without overwriting. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"vnode_address":{"type":"string","description":"Decimal or 0x-prefixed vnode address from mae_macos_list_files"},"output":{"type":"string"},"max_bytes":{"type":"integer","minimum":4096,"maximum":1073741824,"default":1073741824}},"required":["path","vnode_address","output"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_recover_filesystem",
            "Recreate safe directories and export resident cached pages for regular files reachable from active mounted vnode lists. Missing pages are zero-filled and reported. Requires an existing output directory; file outputs are created without overwriting. The initial profile path covers Mavericks 10.9.3 x64.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_dir":{"type":"string"},"max_files":{"type":"integer","minimum":1,"maximum":16384,"default":1000},"max_file_bytes":{"type":"integer","minimum":4096,"maximum":1073741824,"default":268435456},"max_total_bytes":{"type":"integer","minimum":4096,"maximum":4294967296u64,"default":1073741824}},"required":["path","output_dir"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_list_zones",
            "Enumerate profile-described macOS allocator zones, including names, active counts, free counts when sum_count is available, element sizes, and zone-list addresses. Supports the linked _first_zone list and legacy fixed zone_array fallback. Requires exact-banner symbols and captured x86_64 kernel page tables.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":4096,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dead_procs",
            "Recover candidate terminated process records from the `proc` zone free-elements list. Reports object addresses, PID/PPID/PGID, UID/GID, short name, state byte, active-list overlap, per-record read status, and traversal diagnostics. Free-list contents can be stale or reused and do not prove a complete historical process; exact-banner symbols and x86_64 kernel page tables are required.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dead_vnodes",
            "Recover residual vnode records from the `vnodes` zone free-elements list. Reports addresses, residual paths/names, parent and mount pointers, type/flags/ID, active mount-list overlap, and bounded read diagnostics. Freed metadata may be stale or reused. Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dead_sockets",
            "Recover residual socket records from the `socket` zone free-elements list. Decodes AF_UNIX paths and TCP/UDP/other Internet endpoints, TCP states, socket type/state, and PCB pointers. Freed objects may be stale or reused; exact-banner symbols and captured x86_64 kernel page tables are required.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_kernel_tables",
            "Read ISF-described macOS syscall and Mach trap handler arrays, returning non-null handler addresses and exact kernel symbol matches. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; kext attribution and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_kernel_apihooks",
            "Read x86_64 XNU syscall and Mach trap handlers and check their first four instructions for direct JMP/CALL redirects. Targets without exact kernel ISF symbols are review leads because kext calls and incomplete symbols can look similar. Kernel/kext-wide function scanning, other architectures, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_check_syscall_shadow",
            "Disassemble the exact-profile x86_64 syscall dispatch functions and report RIP-relative ADD/CMP references to addresses other than sysent. Findings are candidates and do not prove an active or malicious hook; 32-bit layouts and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_check_fop",
            "Enumerate non-null macOS vfsops and vnode operation callbacks from exact-profile tables, returning source names, operation names, addresses, and exact kernel symbol matches. Kext attribution, other layouts, and image comparison remain pending; a callback is not proof of a hook.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":50000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_check_mig_table",
            "Enumerate non-null routines in the exact-profile macOS mig_buckets table, returning indices, routine addresses, and exact kernel symbol matches. An unresolved handler is not proof of a hook; kext attribution, other layouts, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_socket_filters",
            "Walk the ISF-described macOS sock_filter_head list and report non-null callbacks from the 15 standard socket-filter operations, names, and first socket associations. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; kext attribution and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_filters":{"type":"integer","minimum":1,"maximum":4096,"default":4096},"max_handlers":{"type":"integer","minimum":1,"maximum":61440,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_trustedbsd",
            "Walk the ISF-described mac_policy_list and each loaded policy's mac_policy_ops callbacks, reporting non-null members and exact kernel symbol matches. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; kext attribution and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_policies":{"type":"integer","minimum":1,"maximum":4096,"default":4096},"max_handlers":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_timers",
            "Walk ISF-described macOS per-CPU real-time-clock timer queues and report handler addresses, parameters, deadlines, and entry times. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; kext attribution and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":65536,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_vfsevents",
            "Read the ISF-described fixed macOS VFS watcher table and report each process's active filesystem event subscriptions. Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_watchers":{"type":"integer","minimum":1,"maximum":256,"default":256}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pstree",
            "Render recovered Linux process leaders as a bounded parent/child tree. Optional pid filters task IDs; threads follows profile-described thread_group or signal.thread_head lists to include user threads beneath their TGID leader, and decorate_comm marks user threads with braces and kernel threads with brackets when task_struct.flags is profile-described. Reports active-list membership and ambiguous or missing relationships.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"pid":{"type":"array","items":{"type":"integer","minimum":0,"maximum":4294967295u64},"description":"Optional task ID filter; repeatable PID selection, matching Volatility"},"threads":{"type":"boolean","default":false},"decorate_comm":{"type":"boolean","default":false}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pstree",
            "Render verified active Windows processes as a bounded parent/child tree. Includes PID/PPID, image name, virtual or optional physical offset, thread and cached handle counts, session ID, WoW64 state, creation/exit times, EPROCESS audit image path, PEB command line, and PEB image path when readable. Optional PID filters retain the selected process, its ancestors, and descendants. Accepts an optional identity-verified AMD64 kernel PDB; unresolved fields and incomplete walks remain explicit.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"array","items":{"type":"integer","minimum":0},"description":"Optional process ID filters; selected processes, ancestors, and descendants are retained"},"pdb_path":{"type":"string","description":"Optional local AMD64 kernel PDB; used only after CodeView identity verification"},"physical":{"type":"boolean","default":false,"description":"Return physical offsets in the offset field"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_pstree",
            "Render macOS allproc records as a bounded parent/child tree. Each row includes PID, PPID, process-group ID, UID, and GID, plus its kernel address. Reports duplicate or missing PID relationships, cycles, symbol source, and source list status; unresolved entries remain visible with diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_process_arguments",
            "Recover macOS process argument strings from user-space x86_64 pages through each active process's task.map.pmap page-table root. ISF fields and the TASK_MAP_64BIT enum are profile-derived, strings and counts are bounded, and missing or unsupported user pages are marked unavailable. Validated on the Mavericks 10.9.3 x64 corpus; process candidates outside allproc are not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_bash",
            "Recover timestamped Bash history records from writable private regions of active macOS bash, sh, and dash processes through profile-derived x86_64 task page tables. Results include command strings, timestamps, virtual addresses, unreadable-page counts, bounds, and limitations. File-backed private mappings cannot always be distinguished, history may be stale, and the current x64 structure layout is not corpus-validated.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active shell process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_bash_hash",
            "Recover command-to-path hash-table entries from writable private macOS Bash process regions. Returns process IDs, command keys, cached paths, hit counts, table addresses, coverage, and diagnostics. Supports x86_64 page tables with exact-banner macOS ISFs. Tables are cache artifacts and do not prove successful execution.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"},"pid":{"type":"integer","description":"Optional process ID filter"},"scan_all_processes":{"type":"boolean","default":false,"description":"Scan all processes rather than only processes named bash"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_version",
            "Recover Darwin kernel version banner strings from mapped image bytes without requiring symbols. Returns image offsets and physical addresses when available. Banners can be stale or copied data and do not prove which kernel was active.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100,"default":20}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_profile",
            "Identify a local exact-banner macOS ISF and report the validated KASLR slide, Darwin banner, and symbol source. It does not use Volatility 2's historical profile catalog or Catfish-based profile guesses; broader macOS release coverage remains pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_get_profile",
            "Compatibility alias for Volatility 2 mac_get_profile. Identifies a locally available exact-banner macOS ISF and reports its validated KASLR slide; historical profile catalog and Catfish-based guesses are not implemented.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_find_aslr_shift",
            "Compatibility alias for Volatility 2 mac_find_aslr_shift. Reports the kernel slide validated from a locally available exact-banner ISF. Unsupported releases remain unidentified.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_machine_info",
            "Read macOS kernel major/minor version, RAM size, and maximum/physical/logical CPU counts from the exact-banner ISF-described machine_info structure through captured x86_64 kernel page tables.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_boot_args",
            "Read the profile-described macOS `_PE_state.bootArgs` pointer and `boot_args.CommandLine` array through captured x86_64 kernel page tables. Requires an exact-banner ISF and KASLR slide. This recovers the kernel boot command line only; image comparison is pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_calendar",
            "Carve accepted local macOS Calendar event records from captured image bytes. Reports image file offsets, event descriptions, and locations. Calendar process-private shared/global events and stale-record validation remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_contacts",
            "Recover :ABPerson contact records from writable private macOS process mappings whose first bytes identify SQLite 3. Uses exact-banner x86_64 ISFs and profile-derived process page tables. Returns PID, process name, user virtual address, contact text, per-process coverage, unreadable-page counts, and bounds. Backing paths are unavailable, so private copy-on-write mappings cannot be fully excluded; SQLite pages are not parsed.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_compressed_swap",
            "Recover resident 4 KiB raw or WKdm-compressed pages from Mavericks 10.9.3 x64 XNU compressor segments into create-only files; reports SHA-256 hashes, compressor statistics, traversal diagnostics, and bounds. Segments swapped to disk are skipped; other layouts/codecs and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"},"output_directory":{"type":"string","description":"Existing directory for recovered pages"},"max_pages":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"max_output_bytes":{"type":"integer","minimum":4096,"maximum":1073741824,"default":268435456}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_notes",
            "Find bounded <html>...</html> records in writable private mappings of active macOS processes whose names contain Notes. Uses exact-banner x86_64 ISFs, profile-derived task page tables, and explicit process/image byte bounds. Writes each note to a new file under output_directory and refuses to overwrite existing files. Returns output paths, SHA-256 hashes, virtual addresses, coverage, unreadable-page counts, and diagnostics; backing file paths are not available and private copy-on-write mappings cannot be fully excluded.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"},"output_directory":{"type":"string","description":"Directory for create-only HTML note files"},"pid":{"type":"integer","minimum":0,"description":"Optional Notes process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_adium",
            "Recover message, timestamp, and sender HTML spans from writable private mappings of active processes with Adium in their name. Supports narrow or interleaved-NUL wide marker searches with exact-banner x86_64 ISFs and process page tables. Writes bounded records to create-only files and returns hashes, virtual addresses, coverage, and diagnostics. Backing paths are unavailable, so private copy-on-write mappings cannot be fully excluded.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"},"output_directory":{"type":"string","description":"Directory for create-only message files"},"pid":{"type":"integer","minimum":0,"description":"Optional Adium process ID filter"},"wide":{"type":"boolean","default":false,"description":"Search interleaved-NUL wide markers"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_keychain",
            "Scan exact-banner x86_64 securityd process maps matching the legacy 1 MiB user-address range. Find 0x18 signature records whose pointer resolves to 24 readable bytes within the same map. Returns candidate key bytes as hex with process/map addresses and coverage; keychain-file validation is not implemented and candidates may be false positives.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a macOS memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional securityd process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_process_environment",
            "Recover initial macOS process environment strings from bounded user-stack memory through profile-described x86_64 task page tables. Variables are reported by name/value; missing pages remain unavailable. This does not scan runtime changes or shell-specific variable tables and is validated on Mavericks 10.9.3 x64.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_bash_env",
            "Compatibility alias for the deprecated Volatility 2 mac_bash_env plugin. Recovers the initial environment strings from the process stack through x86_64 task page tables; it does not scan runtime changes or shell-specific variable tables.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_memory_regions",
            "Enumerate profile-described macOS vm_map entries for active processes, including address bounds, size, current and maximum protections, object offsets, sharing, and sub-map flags. Accepts an optional PID filter and bounded process count. Inconsistent links and entry counts remain incomplete; mappings do not imply that every page is resident. Validated on Mavericks 10.9.3 x64.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dump_map",
            "Export one selected macOS process vm_map region through validated x86_64 page tables. Requires PID, map_start, and a new output path; unreadable pages are zero-filled and listed in missing_ranges.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"map_start":{"type":"integer","minimum":0},"output":{"type":"string"}},"required":["path","pid","map_start","output"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_strings",
            "Extract bounded printable ASCII/UTF-16LE strings from physical image bytes and attribute captured pages to exact-profile x86_64 process VMAs, recovered loaded-kext ranges, and the validated vm_kernel_stext..vm_kernel_etext kernel text range. Kernel data, skipped pages, and bounded coverage are reported as limitations.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","description":"Optional active process ID filter"},"min_chars":{"type":"integer","minimum":2,"maximum":1024,"default":8},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"encoding":{"type":"string","enum":["ascii","utf16le","both"],"default":"both"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_malfind",
            "Find executable macOS process mappings, resolve vnode-pager backing paths, and read up to 64 sample bytes through each process's x86_64 page tables. Writable executable mappings are flagged, and samples include up to 12 x86_64 disassembled instructions. An optional dump_directory exports each candidate mapping up to 256 MiB, with a SHA-256 and read-status result; existing files are not overwritten. Requires an exact-banner macOS ISF. Non-vnode pager attribution, other releases, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000},"dump_directory":{"type":"string","description":"Optional existing directory for candidate mapping dumps; existing files are never overwritten"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dyld_maps",
            "Recover loader-reported macOS images from each process's dyld_all_image_infos and image-info array through profile-selected x86_64 process page tables. Returns load addresses, user-space path strings, declared image counts, per-process read status, PID filtering, and result bounds. Image metadata does not prove that pages are resident or that an image remains executable; validated on Mavericks 10.9.3 x64.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_apihooks",
            "Inspect x86_64 macOS dyld regular and lazy binding slots, compare resolved target ownership with declared dependency image ranges, and decode the first four target instructions for direct JMP/CALL, MOV-immediate/JMP, and PUSH/RET redirects. Requires exact-banner ISF symbols and dyld image metadata. Chained fixups, threaded binds, other architectures, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_ldrmodules",
            "Compare Mach-O headers found at macOS process vm_map range starts with dyld image load addresses. Reports PID, name, address, vm_map/dyld membership, and readable vnode-pager paths. The initial path supports the exact Mavericks 10.9.3 x64 profile; non-vnode pager types, other releases, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_network",
            "Recover macOS TCP, UDP, raw-IP, and UNIX sockets from profile-described PCB tables and active process file descriptors. Returns endpoints, ports, TCP states, UNIX paths, process owners, file descriptors, and bounded diagnostics. Global PCB records without an open descriptor have no owner; stale records and unsupported layouts remain possible.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_list_raw",
            "Walk rawcb_list_head and match each raw socket pointer to DTYPE_SOCKET descriptors owned by processes reached through the global task queue. Returns process names, PIDs, file descriptors, socket/rawcb addresses, task and descriptor counts, unmatched raw sockets, and bounded diagnostics. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_arp",
            "Walk the exact-profile global llinfo_arp list and resolve each route's IPv4 destination, link-layer gateway address, interface, counters, and raw route time fields. Uses bounded pointer/cycle checks. The initial profile path covers Mavericks 10.9.3 x64; normalized time/expiration/delta fields, other releases, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_routes",
            "Walk the exact-profile IPv4 radix route tree at rt_tables[2]. Returns destination and gateway addresses, interface, flags, packet counters, and raw XNU route timing values with bounded cycle/read checks. The initial profile path covers Mavericks 10.9.3 x64; IPv6 route trees, normalized time/expiration/delta fields, other releases, and image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dmesg",
            "Recover the XNU kernel message ring from msgbufp using the exact-banner macOS ISF. Returns lines in circular-buffer order, the kernel banner, symbol source, ring metadata, and bounded diagnostics. The available profile describes Mavericks 10.9.3 x64; other layouts remain unverified.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_ifconfig",
            "Recover macOS network interfaces, IPv4/IPv6 addresses, link-layer addresses, and promiscuous flags from the exact-banner XNU ISF. Uses bounded queue walks and reports list and read diagnostics; the available profile describes Mavericks 10.9.3 x64 and other layouts remain unverified.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_process_memory",
            "Recover Linux process arguments and environment strings from mm_struct ranges through x86/x86_64 user page tables. x86_64 selects LA57 from runtime VMCOREINFO or a validated task-address-to-physical mapping; unresolved low-address modes remain incomplete. Accepts an optional process leader PID filter and returns per-process availability, user virtual ranges, and diagnostics; unavailable pages are not treated as empty strings.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_psaux",
            "Return Volatility-style Linux PsAux rows with PID, PPID, COMM, and recovered ARGS from active process leaders. Uses profile-derived mm_struct argument ranges and supported x86/x86_64 user page tables; missing argument pages or parent metadata remain incomplete. Kernel threads use bracketed comm names, and image comparison remains pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_process_hollow",
            "Compare defined executable function symbols in a known-good ELF file with matching process memory at a supplied VMA base. Returns byte mismatches, per-function hashes, previews, unavailable counts, and per-process diagnostics. Requires path, base, and known_good file path; differences are leads, not proof of process hollowing.",
            json!({"type":"object","properties":{"path":{"type":"string"},"base":{"type":"string","description":"Decimal or 0x-prefixed VMA start address"},"known_good":{"type":"string","description":"Path to the known-good ELF executable or shared library"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","base","known_good"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_dynamic_env",
            "Recover NAME=VALUE environment entries for Linux process leaders using exact-profile mm_struct.env_start/env_end ranges and supported x86/x86_64 page tables. Returns per-process values and read diagnostics. This covers the environment data goal of Volatility 2 linux_dynamic_env but does not reproduce its Bash-specific helper.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_envars",
            "Recover Volatility 3 Envars rows with PID, PPID, COMM, KEY, and VALUE from active Linux process leaders. Applies the plugin's 8192-byte environment-range limit; larger ranges, kernel threads, and malformed tails are omitted with diagnostics. Missing pages remain incomplete and image comparison is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_bash_env",
            "Recover Linux process environment NAME=VALUE entries through the Volatility 2 linux_bash_env plugin view. Reads profile-described mm_struct environment ranges through supported x86/x86_64 page tables; it does not emulate the Bash-specific helper.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_psenv",
            "Return Volatility 2 linux_psenv rows with process name, PID, and a joined Environment string. Applies the upstream 4085-byte effective environment cap and keeps only entries containing exactly one '='. Uses profile-backed process page tables; unreadable data and image comparison remain limitations.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_process_spoofing",
            "Compare each active Linux process leader's executable-path basename, argv[0] basename, and 15-character comm value. Reports mismatches as review candidates, with per-process path and argument availability; mismatches do not prove malicious intent. Supports an optional PID filter.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_bash_history",
            "Recover Linux shell history from bash, sh, and dash process heaps using exact-profile page tables, following Volatility 3's Bash plugin process-name scope. Returns commands, Unix timestamps, process virtual addresses, unreadable-page counts, bounds, and limitations. History records may be stale and do not prove that a command completed successfully.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":1,"description":"Optional recovered Bash process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_bash_hash",
            "Recover Linux Bash command-to-executable hash-table entries from supported process heaps using exact-profile process page tables. Returns command names, executable paths, hit counts, process addresses, unreadable-page counts, and scan limitations. Hash entries describe remembered command resolution, not successful execution.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":1,"description":"Optional recovered Bash process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_dmesg",
            "Recover Linux kernel printk messages with an exact-release profile and validated symbol-to-physical mappings. Returns buffer addresses, format, byte and message counts, text, and structured records with facility, severity, timestamp, caller when available, and individual message lines. Modern printk rings include committed and finalized records and profile-described subsystem/device lines when metadata and runtime mappings validate; this path is validated on Ubuntu 6.5 x86_64. Concurrent ring consistency, unavailable symbol metadata, and overwritten records remain limitations.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_slabinfo",
            "Summarize legacy Linux SLAB allocator caches using exact-release ISF or DWARF layouts and validated kernel page tables. Returns cache names, object/slab counts, sizes, traversal checks, and limitations. SLUB layouts are detected but not decoded.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_mount_cache",
            "Enumerate Linux mount/vfsmount objects using legacy SLAB caches and readable active mnt_namespace.list chains or mounts RB trees. Returns profile-available mount/parent IDs, namespace pointer/inode ID and active process owners, device major/minor and source, filesystem type, mount/superblock options, propagation fields, reconstructed path, and read-only state. Set unallocated=true to include objects marked free by SLAB metadata. Global SLUB cache scanning, propagate_from resolution, and namespaces without active process owners are not covered.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"unallocated":{"type":"boolean","default":false,"description":"Include objects marked free by legacy SLAB metadata"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_mount",
            "Volatility-compatible mount view. Enumerates profile-described mounts from legacy SLAB caches and active process-owned namespace lists or RB trees, returning available mount/parent IDs, namespace owners, paths, filesystem/device metadata, options, propagation fields, and read-only state. Global SLUB cache scanning, propagate_from resolution, and namespaces without active process owners are not covered.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"unallocated":{"type":"boolean","default":false,"description":"Include objects marked free by legacy SLAB metadata"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_truecrypt_passphrase",
            "Scan recovered [heap] VMAs of active process leaders named truecrypt for Volatility-compatible PASSPHRASE structures. Returns candidate passphrase bytes, addresses, heap coverage, and diagnostics. Heap scans are capped at 64 MiB.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_dentry_cache",
            "Enumerate Linux dentry objects from the legacy SLAB dentry cache and recover parent paths plus profile-available inode metadata. Set unallocated=true to include objects marked free by SLAB metadata. SLUB caches are unsupported and 32-bit paths are not yet image-validated.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"unallocated":{"type":"boolean","default":false,"description":"Include objects marked free by legacy SLAB metadata"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_vma_cache",
            "Enumerate vm_area_struct objects from the legacy Linux SLAB cache with profile-available ranges, process owners, and backing paths. Set unallocated=true to include objects marked free by SLAB metadata. SLUB is unsupported and 32-bit image validation is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"unallocated":{"type":"boolean","default":false,"description":"Include objects marked free by legacy SLAB metadata"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_sk_buff_cache",
            "Recover packet bytes from allocated sk_buff objects in legacy Linux SLAB caches. Set unallocated=true to include objects marked free by SLAB metadata. Writes one bounded packet file per object into the required existing output_directory; files are created without overwriting existing files. SLUB, nonlinear fragments, and 32-bit image validation are unsupported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string","description":"Existing directory for newly created packet files"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000},"unallocated":{"type":"boolean","default":false,"description":"Include objects marked free by legacy SLAB metadata"}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pkt_queues",
            "Export packet bytes queued on process-visible Linux socket receive and write queues. Requires an existing output_directory; files are created without overwriting existing files. Returns per-queue packet lengths, byte counts, hashes, and diagnostics. Kernel-only sockets, nonlinear skb fragments, and 32-bit validation are unsupported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"output_directory":{"type":"string","description":"Existing directory for newly created packet queue files"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_list_raw",
            "Walk the legacy global packet_sklist and match packet-socket inode numbers to process open descriptors. Returns packet socket kernel addresses and any owning PID, process, and FD. Per-network-namespace packet lists are not yet supported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_memory_regions",
            "Walk supported Linux mm_struct.mmap linked lists or x86_64 maple trees and return process virtual-memory ranges, permissions, file offsets, optional paths reconstructed through dentry and mount chains when profile metadata is available, and traversal status. Accepts an optional PID filter. Unknown maple node layouts and page residency are not covered.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_maps",
            "Return Volatility 3 linux.proc.Maps-style VMA rows from profile-described Linux mapping lists, trees, or maple trees. Supports optional PID and virtual-address filters. Reports start/end, flags, page offset, path, permissions, and inode address; inode numbers, device major/minor, and the optional dump mode are not yet included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"addresses":{"type":"array","items":{"type":"integer","minimum":0},"description":"Optional virtual addresses; include VMAs containing any listed address"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_proc_maps_rb",
            "Force the profile-described Linux VMA red-black tree traversal for the Volatility 2 linux_proc_maps_rb view. Returns process mappings and explicit per-process diagnostics when a supported tree layout or captured nodes are unavailable; does not fall back to mmap lists or maple trees.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_proc_maps",
            "Force the profile-described legacy mm_struct.mmap linked-list traversal for the Volatility 2 linux_proc_maps view. Returns process mappings and explicit per-process diagnostics when a supported list layout or captured nodes are unavailable; does not fall back to red-black or maple trees.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_dump_map",
            "Export one Linux process VMA to a new local file. Supply a PID, decimal or 0x-prefixed VMA start address from mae_linux_memory_regions, and destination path. VMA bytes are streamed to disk; unavailable pages are zero-filled and reported in missing_ranges. Output size is limited by available storage. Existing files are never overwritten. Returns byte count, profile source, and SHA-256.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":1},"start":{"type":"string","description":"Decimal or 0x-prefixed hexadecimal VMA start address"},"destination":{"type":"string","description":"New output file path; existing files are rejected"}},"required":["path","pid","start","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_dump_maps",
            "Export all recovered VMAs for one Linux process as separate files under a new or existing output directory. VMA bytes are streamed to disk; unavailable pages are zero-filled and listed in missing_ranges. Output size is limited by available storage. Existing files are not overwritten. Returns per-map results and an aggregate status.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":1},"output_directory":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","pid","output_directory"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_memmap",
            "Walk recovered Linux process VMAs and resolve virtual addresses through x86/x86_64 page tables. Returns physical address, leaf page size, permissions, mapping status, and whether the mapped physical byte is present in the image. Includes unmapped ranges and reports bounds and walk diagnostics; it does not dump page contents.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":1,"description":"Optional PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_file_descriptors",
            "Enumerate open file descriptors for Linux process leaders using exact-profile files_struct and fdtable layouts. Returns FD numbers, file object offsets, optional dentry paths, file flags/mode/position, inode numbers, and per-process traversal status. Accepts an optional PID filter.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_lsof",
            "List process- and thread-visible Linux open files with inode type, permission mode, size, device, path, file descriptor, raw inode access/change/modification times, and Volatility-style UTC timestamp text. Raw times are Unix seconds plus nanoseconds; text uses microsecond precision. Set files_only to retain regular files; optional pid restricts the task scan. Image comparison remains pending; thread rows require a complete profile-described thread-list walk.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"files_only":{"type":"boolean","default":false},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_kernel_opened_files",
            "List Linux process file-descriptor references using exact-profile files_struct/fdtable layouts. Returns process IDs, descriptor numbers, inode/file object addresses, paths, and traversal diagnostics. This exposes the evidence used by Volatility 2 linux_kernel_opened_files but does not compare against the global dentry cache or apply its dentry filters.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_getcwd",
            "Recover current working directories from profile-described task_struct.fs and fs_struct.pwd values. Returns task IDs, active-list membership, fs and path addresses, reconstructed mount-aware paths, and per-task diagnostics. Requires x86_64 exact profiles; recovered candidates with unknown active-list membership remain identified as such.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_cpuinfo",
            "Report online Linux processor vendor and model identifiers from exact-profile cpuinfo_x86 structures. Uses per-CPU cpu_info and __per_cpu_offset when available, or boot_cpu_data for the single-CPU fallback. Returns the online CPU count, source, profile, processor IDs, and incomplete-layout diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":256,"default":256}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_info_regs",
            "Read saved x86_64 context-switch register slots below each recovered task's thread_struct.sp0 using exact profile offsets and validated kernel page tables. These are saved task registers, not live CPU state. Returns per-task registers, active-list membership, and read diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_process_stack",
            "Recover bounded user-mode frames for active Linux tasks, including recovered user threads. Reads saved register frames and shared process stacks through profile-backed page tables, follows preserved frame pointers, and falls back to validating direct E8 call return addresses in executable mappings. Results are bounded and PID-filterable; full disassembly, symbols, and Volatility's broader stack heuristics are not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process leader PID filter"},"max_results":{"type":"integer","minimum":1,"maximum":10000,"default":10000}} ,"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_fbdev",
            "Enumerate registered Linux fbdev framebuffers using exact-profile fb_info layouts and validated x86_64 kernel mappings. Returns screen-base addresses, device IDs, virtual dimensions, line length, pixel depth, pixel bitfields, and state. Supports up to 32 devices; raw data is not written by this read-only scan.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":32,"default":32}},"required":["path"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_export_linux_framebuffers",
            "Dump registered Linux fbdev raw buffers into a new destination directory. Each buffer is separately bounded to 128 MiB, named with framebuffer ID and virtual dimensions, and returned with SHA-256. This writes raw bytes and does not convert pixel formats to PNG.",
            json!({"type":"object","properties":{"path":{"type":"string"},"destination":{"type":"string","description":"Destination directory for new raw framebuffer files"},"max_results":{"type":"integer","minimum":1,"maximum":32,"default":32}},"required":["path","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pscallstack",
            "Scan saved x86_64 task kernel stacks for leaders and recovered user threads from thread_struct.sp to the inferred stack-window end. Resolve pointer-sized values against available exact-profile core, loaded-module, BPF, and ftrace kallsyms, and return module attribution when available. Accepts an optional PID filter, unresolved-value switch, and result bound. This is a bounded value scan rather than an architecture-aware unwinder; stack values may be data or stale.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional task PID filter"},"include_unresolved":{"type":"boolean","default":false},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_route_cache",
            "Recover IPv4 destination and gateway routes from legacy kernels exposing rt_hash_mask and rt_hash_table. Returns device names, route addresses, scan bounds, and diagnostics. Modern kernels removed this route cache and report unsupported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_find_file",
            "Search mounted Linux filesystems for resident dentry paths, superblock inode-list entries, and validated inode alias names, returning inode addresses for page-cache follow-up. Rows include profile-validated mount-namespace pointers and process IDs when task namespace fields are available. When exact fs_struct root fields resolve, process_path_views include chroot-relative paths where the recovered namespace path falls beneath the process root, including validated process-root mounts absent from the mount hash. This does not prove a process opened the file or account for all bind-mount and permission effects. Mount hash traversal retries the alternate list_head/hlist strategy only when profile-directed scanning returns invalid buckets, and selects it when structural validation yields more mounts without increasing invalid buckets or equal mounts with fewer invalid buckets. Inodes without a mounted path have path=null; alias names are not full paths. Requires exact profile-described layouts and reports partial traversal.",
            json!({"type":"object","properties":{"path":{"type":"string"},"path_filter":{"type":"string","description":"Optional exact absolute path filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_page_cache",
            "Enumerate resident Linux XArray page-cache pages for an inode address recovered by a validated MAE result, including inode addresses from mounted superblock inode lists returned by mae_linux_find_file. Returns page indexes, physical and source offsets, bounded previews, and unreadable-page counts. Supports x86_64 XArray layouts; it does not discover inode structures outside the mounted filesystem lists or reconstruct fragmented files.",
            json!({"type":"object","properties":{"path":{"type":"string"},"inode_address":{"type":"string","description":"Kernel virtual inode address from mae_linux_file_descriptors (hex or decimal)"},"max_results":{"type":"integer","minimum":1,"maximum":65536,"default":4096}},"required":["path","inode_address"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_linux_recover_fs",
            "Recover mounted Linux regular files into a new gzip-compressed USTAR archive. Requires an exact supported kernel profile and combines mounted dentry paths with resident page-cache contents. Missing cached bytes are zero-filled and reported as partial; symlinks and non-regular inode types are skipped. Existing destination paths are rejected.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Source memory image"},"destination":{"type":"string","description":"New local .tar.gz destination; existing paths are rejected"},"max_files":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path","destination"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_linux_tmpfs",
            "List allocated tmpfs mounts recovered from Linux mount/vfsmount caches, or recover one selected mount into a new gzip USTAR archive. Provide both destination and one-based superblock_index to recover; omit both to list mounts. Files are filtered by the selected mount object and reconstructed from resident page-cache data. Existing destinations are rejected.",
            json!({"type":"object","properties":{"path":{"type":"string"},"destination":{"type":"string","description":"New local .tar.gz archive path; required with superblock_index"},"superblock_index":{"type":"integer","minimum":1,"description":"One-based tmpfs mount index from the listing"},"max_files":{"type":"integer","minimum":1,"maximum":10000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_export_linux_cached_file",
            "Reconstruct a file from resident Linux page-cache pages into a new output path. The adjacent .mae.json manifest lists missing source byte ranges; unavailable pages are zero-filled in the output and the result is marked partial. Existing output or manifest paths are rejected. Supports x86_64 XArray layouts and files up to 256 MiB.",
            json!({"type":"object","properties":{"path":{"type":"string"},"inode_address":{"type":"string","description":"Kernel virtual inode address from a validated MAE result"},"destination":{"type":"string","description":"New local output file path; the output and adjacent manifest must not exist"},"max_results":{"type":"integer","minimum":1,"maximum":65536,"default":4096}},"required":["path","inode_address","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_modules",
            "Scan for Linux kernel module structures using an exact-release local DWARF/ISF profile or an exact-banner x86/x86_64 ISF acquired from the MAE remote index. Returns module names, states, offsets, active-list membership, and profile-described section names/virtual addresses when the section layout and address translation validate. Partial or unavailable section records and candidate-scan limits remain explicit.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_modxview",
            "Compare Linux module candidates across the memory scan, active module list, and sysfs. Returns per-view status, name-correlated membership, candidate counts, raw module taint masks, and decoded taint characters/descriptions when a readable ISF taint_flags table is available. Incomplete view membership remains unknown; static taint fallback and object-address correlation are not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_linux_module_extract",
            "Reconstruct a validated Linux module as an ELF file by default, using profile-derived kernel mappings. Provide a core_base from mae_linux_modules. The ELF includes a bounded synthesized .symtab/.strtab from module kallsyms for named symbols that map into recovered sections; section boundaries and symbol binding/type are inferred. Unreadable section pages are zero-filled and listed in unreadable_ranges, including released init sections. Relocations are not reconstructed. Symbol-scan status, truncation, count, and any diagnostic are returned. Set format to raw to export the loaded core allocation instead. Existing destination paths are rejected.",
            json!({"type":"object","properties":{"path":{"type":"string"},"core_base":{"type":"string","description":"Module core base address from mae_linux_modules (hex or decimal)"},"destination":{"type":"string","description":"New local ELF or raw output file path; existing paths are rejected"},"format":{"type":"string","enum":["elf","raw"],"default":"elf","description":"Output format; defaults to ELF reconstruction"}},"required":["path","core_base","destination"],"additionalProperties":false}),
        ),
        write_tool(
            "mae_linux_moddump",
            "Compatibility alias for the ELF reconstruction path in mae_linux_module_extract. It writes an ELF32/ELF64 section image and synthesized module-kallsyms symbol table. Relocations are not reconstructed; inferred section bounds and symbol metadata are disclosed. Existing destination paths are rejected.",
            json!({"type":"object","properties":{"path":{"type":"string"},"core_base":{"type":"string","description":"Module core base address from mae_linux_modules (hex or decimal)"},"destination":{"type":"string","description":"New local ELF destination; existing paths are rejected"}},"required":["path","core_base","destination"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_modules",
            "Compare Linux module names from the validated active modules list with the sysfs module_kset. Reports sysfs-only module candidates with list completeness and traversal diagnostics; candidates are not proof of concealment because stale kobjects may remain.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_netfilter",
            "Enumerate modern per-network-namespace IPv4/IPv6 Linux netfilter hook registrations on x86 and x86_64, resolving exact core symbols or validated module core ranges. Older global/list layouts, ARP, bridge, DECnet, and per-device NETDEV hooks are unsupported; unresolved handlers are investigative leads, not proof of malicious activity.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_tcp",
            "Recover profile-described IPv4/IPv6 TCP socket candidates from Linux images. Returns endpoints, TCP state, offsets, exact descriptor owners, and active TCP-table membership when tcp_hashinfo and every profile-described hlist chain validate; unavailable or incomplete traversals leave membership unknown.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_udp",
            "Recover profile-described IPv4/IPv6 UDP socket candidates from Linux images, including bound and connected endpoints. Returns exact process/FD owners and active-table membership when exact profile metadata bounds and validates both legacy udp_hash or modern udp_table hash arrays; otherwise membership remains unknown.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_netscan",
            "Recover profile-described IPv4/IPv6 TCP, UDP, and raw-IP socket candidates in one Linux image pass. Returns separate protocol rows, process/FD owners, TCP/UDP active-table status, and scan limitations. This is MAE's combined counterpart to Volatility 2 linux_netscan; profile and image parity remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_netstat",
            "Combine profile-described Linux TCP, UDP, Unix-domain, and legacy global packet-socket extraction in one query. Shares recovered process and file-descriptor data across the socket scans and returns separate protocol rows, scan status, per-protocol truncation, profile metadata, and diagnostics. Per-network-namespace packet lists and other network objects remain unsupported.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_sockstat",
            "List sockets reachable through process file descriptors with profile-described family, type, protocol, state, and attached classic/eBPF filter metadata. Optional pid narrows the descriptor scan. Network namespace IDs, endpoints for non-IP families, and unreferenced kernel sockets are outside this view.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_sockscan",
            "Scan Linux memory for profile-described TCP, UDP, raw-IP, Unix-domain, and legacy global packet sockets in one table. Profile-relocated sock.sk_destruct, socket_file_ops, and sockfs_dentry_operations signatures add validated candidates outside active lists and process descriptors. The inet scan searches memory; Unix and packet sockets use kernel tables, and other families are included when process descriptors expose them. Rows include endpoints when available, state, owners, filters, active-table membership, and scan source. Modern per-network-namespace packet lists and exact image comparison remain pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_unix_sockets",
            "Recover profile-described Linux AF_UNIX socket candidates with socket type, state, resident pathname, optional peer pathname, process owners, and active-table membership when the exact symbol and reciprocal hlist links validate.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_list_extractors",
            "List implemented and planned MAE extractors, including their known limitations. Use this before claiming that an artifact type was checked.",
            json!({"type":"object","properties":{},"additionalProperties":false}),
        ),
    ]
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name":name,
        "description":description,
        "inputSchema":input_schema,
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
    })
}

fn write_tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name":name,
        "description":description,
        "inputSchema":input_schema,
        "annotations":{"readOnlyHint":false,"destructiveHint":false,"openWorldHint":false}
    })
}

fn call_tool(params: &Value) -> Result<Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("tools/call requires a tool name"))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let output = match name {
        "mae_inspect_image" => {
            let path = required_str(&args, "path")?;
            serde_json::to_value(inspect_image(path)?)?
        }
        "mae_machoinfo" => {
            let image = MemoryImage::open(required_str(&args, "path")?)?;
            serde_json::to_value(scan_macho_info(&image)?)?
        }
        "mae_layerwriter_list" => {
            let image = MemoryImage::open(required_str(&args, "path")?)?;
            serde_json::to_value(list_layers(&image))?
        }
        "mae_layerwriter" => {
            let path = required_str(&args, "path")?;
            let destination = required_str(&args, "destination")?;
            let block_size =
                args.get("block_size")
                    .and_then(Value::as_u64)
                    .unwrap_or(crate::layer_writer::DEFAULT_BLOCK_SIZE as u64)
                    .clamp(1, crate::layer_writer::MAX_BLOCK_SIZE as u64) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(write_layer(&image, destination, block_size)?)?
        }
        "mae_framework_info" => serde_json::to_value(framework_info())?,
        "mae_timeliner" => {
            let path = required_str(&args, "path")?;
            let max_events = args
                .get("max_events")
                .and_then(Value::as_u64)
                .unwrap_or(100_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_timeline(&image, max_events)?)?
        }
        "mae_vmscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_vmscan(&image, max_results))?
        }
        "mae_isf_info" => {
            let path = required_str(&args, "path")?;
            serde_json::to_value(inspect_isf(std::path::Path::new(path))?)?
        }
        "mae_analyze_image" => {
            let path = required_str(&args, "path")?;
            serde_json::to_value(analyze_image(path)?)?
        }
        "mae_search_memory" => {
            let path = required_str(&args, "path")?;
            let query = required_str(&args, "query")?;
            let max_hits = args
                .get("max_hits")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(1, 1000) as usize;
            let image = MemoryImage::open(path)?;
            let hits = search_image(
                &image,
                query,
                &[SearchEncoding::Ascii, SearchEncoding::Utf16Le],
                max_hits,
            )?;
            json!({
                "artifact":"memory_string",
                "status":if hits.truncated {"incomplete"} else if hits.hits.is_empty() {"not_found_after_completed_checks"} else {"found"},
                "checks":["exact ASCII search","exact UTF-16LE search"],
                "path":image.path(),
                "image_size_bytes":image.len(),
                "query":query,
                "hits":hits.hits,
                "truncated":hits.truncated
            })
        }
        "mae_extract_strings" => {
            let path = required_str(&args, "path")?;
            let min_chars = args
                .get("min_chars")
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .clamp(2, 1024) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10000) as usize;
            let image = MemoryImage::open(path)?;
            let strings = extract_image_strings(&image, min_chars, max_results, true, true)?;
            json!({
                "artifact":"memory_strings",
                "status":if strings.len() == max_results {"incomplete"} else if strings.is_empty() {"not_found_after_completed_checks"} else {"found"},
                "path":image.path(),
                "image_size_bytes":image.len(),
                "min_chars":min_chars,
                "result_limit":max_results,
                "truncated":strings.len() == max_results,
                "strings":strings
            })
        }
        "mae_file_artifacts" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_file_artifacts(&image, max_results)?)?
        }
        "mae_export_file_artifact" => {
            let path = required_str(&args, "path")?;
            let destination = required_str(&args, "destination")?;
            let file_offset = args
                .get("file_offset")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("file_offset must be a non-negative integer"))?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            let candidates = scan_file_artifacts(&image, max_results)?;
            let artifact = candidates
                .artifacts
                .iter()
                .find(|artifact| artifact.file_offset == file_offset)
                .ok_or_else(|| {
                    anyhow!(
                        "no supported candidate at file offset 0x{file_offset:x} in the scanned result set ({} results, truncated={})",
                        candidates.artifacts.len(),
                        candidates.truncated
                    )
                })?;
            serde_json::to_value(export_file_artifact(&image, artifact, destination)?)?
        }
        "mae_read_memory" => {
            let path = required_str(&args, "path")?;
            let offset = args
                .get("offset")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("offset must be a non-negative integer"))?;
            let length = args
                .get("length")
                .and_then(Value::as_u64)
                .unwrap_or(256)
                .clamp(1, MAX_READ_BYTES as u64) as usize;
            let image = MemoryImage::open(path)?;
            let start = usize::try_from(offset).map_err(|_| anyhow!("offset is too large"))?;
            if start >= image.bytes().len() {
                return Err(anyhow!("offset {offset} is outside the image"));
            }
            let end = start.saturating_add(length).min(image.bytes().len());
            let bytes = &image.bytes()[start..end];
            let hex = bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii: String = bytes
                .iter()
                .map(|b| {
                    if (0x20..=0x7e).contains(b) {
                        *b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            json!({"path":image.path(),"offset":offset,"length":bytes.len(),"hex":hex,"ascii":ascii})
        }
        "mae_read_process_memory" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("pid must be a non-negative integer"))?;
            let address = args
                .get("virtual_address")
                .ok_or_else(|| anyhow!("virtual_address is required"))?;
            let virtual_address = if let Some(number) = address.as_u64() {
                number
            } else if let Some(string) = address.as_str() {
                parse_address(string)?
            } else {
                return Err(anyhow!(
                    "virtual_address must be a non-negative integer or address string"
                ));
            };
            let length = args
                .get("length")
                .and_then(Value::as_u64)
                .unwrap_or(256)
                .clamp(
                    1,
                    crate::process_memory_read::MAX_PROCESS_MEMORY_READ as u64,
                ) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(crate::process_memory_read::read_process_memory(
                &image,
                pid,
                virtual_address,
                length,
            )?)?
        }
        "mae_banners" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(extract_banners(&image, max_results)?)?
        }
        "mae_linux_banner" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 1000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(extract_linux_banners(&image, max_results)?)?
        }
        "mae_linux_lime_info" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_lime_info(&image))?
        }
        "mae_linux_aslr_shift" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_aslr_shift(&image)?)?
        }
        "mae_linux_arp" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_arp(&image, max_results)?)?
        }
        "mae_windows_processes" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let result = if let Some(pdb_path) = args.get("pdb_path").and_then(Value::as_str) {
                scan_windows_processes_with_pdb(
                    &image,
                    max_results,
                    std::path::Path::new(pdb_path),
                )?
            } else {
                scan_windows_processes(&image, max_results)?
            };
            let mut output = serde_json::to_value(result)?;
            let candidate_count = output
                .get("processes")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            output["candidate_count"] = json!(candidate_count);
            if let Some(pid) = pid {
                let processes = output
                    .get_mut("processes")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| anyhow!("Windows process result omitted its process list"))?;
                processes.retain(|process| process.get("pid").and_then(Value::as_u64) == Some(pid));
                output["process_filter"] = json!(pid);
            }
            output
        }
        "mae_windows_pslist" => {
            let path = required_str(&args, "path")?;
            let pids = args
                .get("pids")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|value| {
                            value
                                .as_u64()
                                .context("pids must contain unsigned integers")
                        })
                        .collect::<anyhow::Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let physical = args
                .get("physical")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_pslist(
                &image,
                &pids,
                max_results,
                physical,
                pdb_path,
            )?)?
        }
        "mae_windows_psscan" => {
            let path = required_str(&args, "path")?;
            let pids = args
                .get("pid")
                .and_then(Value::as_array)
                .map(|values| values.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
                .unwrap_or_default();
            let physical = args
                .get("physical")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_psscan(
                &image,
                &pids,
                max_results,
                physical,
                pdb_path,
            )?)?
        }
        "mae_windows_psxview" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_psxview(&image, max_results)?)?
        }
        "mae_windows_statistics" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_statistics(&image)?)?
        }
        "mae_windows_virtmap" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_virtmap(&image)?)?
        }
        "mae_windows_truecrypt_passphrase" => {
            let path = required_str(&args, "path")?;
            let minimum_length = args
                .get("minimum_length")
                .and_then(Value::as_u64)
                .unwrap_or(5)
                .clamp(1, 64) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_truecrypt_passphrases(
                &image,
                minimum_length,
                max_results,
            )?)?
        }
        "mae_windows_truecrypt_summary" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_truecrypt_summary(&image, max_results)?)?
        }
        "mae_windows_truecrypt_master" => {
            let path = required_str(&args, "path")?;
            let version = args
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("7.1a");
            let output_directory = args.get("output_directory").and_then(Value::as_str);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_truecrypt_master_keys(
                &image,
                version,
                max_results,
                output_directory.map(std::path::Path::new),
            )?)?
        }
        "mae_windows_verinfo" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_verinfo(&image, max_results)?)?
        }
        "mae_windows_iat" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_iat(&image, pid, max_results)?)?
        }
        "mae_windows_api_hooks" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_api_hooks(&image, pid, max_results)?)?
        }
        "mae_windows_direct_system_calls" | "mae_windows_malware_direct_system_calls" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_direct_syscalls(&image, pid, max_results)?)?
        }
        "mae_windows_indirect_system_calls" | "mae_windows_malware_indirect_system_calls" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_indirect_syscalls(&image, pid, max_results)?)?
        }
        "mae_windows_etwpatch" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_etwpatch(&image, pid, max_results)?)?
        }
        "mae_windows_unhooked_system_calls" | "mae_windows_malware_unhooked_system_calls" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_unhooked_syscalls(&image, pid, max_results)?)?
        }
        "mae_windows_pe_symbols" => {
            let path = required_str(&args, "path")?;
            let module = required_str(&args, "module")?;
            let symbols = args
                .get("symbols")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_string)
                        .ok_or_else(|| anyhow!("each symbol must be a string"))
                })
                .collect::<Result<Vec<_>>>()?;
            let addresses = args
                .get("addresses")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|value| {
                    value.as_u64().map(Ok).unwrap_or_else(|| {
                        value
                            .as_str()
                            .ok_or_else(|| {
                                anyhow!("each address must be an integer or address string")
                            })
                            .and_then(parse_address)
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let source = args
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("processes");
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_pe_symbols_from_source(
                &image,
                module,
                &symbols,
                &addresses,
                source,
                pid,
                max_results,
            )?)?
        }
        "mae_windows_skeleton_key_check" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 4096) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_skeleton_key_check(&image, pid, max_results)?)?
        }
        "mae_windows_pool_scan" => {
            let path = required_str(&args, "path")?;
            let tags = args
                .get("tags")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|value| {
                            value
                                .as_str()
                                .map(str::to_string)
                                .ok_or_else(|| anyhow!("each pool tag must be a string"))
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_pool_with_pdb(
                &image,
                &tags,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_multiscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results_per_scanner")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_multiscan(&image, max_results)?)?
        }
        "mae_windows_raw2dmp" => {
            let path = required_str(&args, "path")?;
            let output = required_str(&args, "output")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(convert_windows_raw_to_dmp(&image, output)?)?
        }
        "mae_windows_objtypescan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_objtypescan(&image, max_results)?)?
        }
        "mae_windows_pool_peek" => {
            let path = required_str(&args, "path")?;
            let tag = required_str(&args, "tag")?;
            let min_size = args.get("min_size").and_then(Value::as_u64).unwrap_or(0) as usize;
            let max_size = args.get("max_size").and_then(Value::as_u64).unwrap_or(4096) as usize;
            let paged = args.get("paged").and_then(Value::as_bool).unwrap_or(false);
            let preview_bytes = args
                .get("preview_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(128) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_pool_peek(
                &image,
                tag,
                min_size,
                max_size,
                paged,
                preview_bytes,
                max_results,
            )?)?
        }
        "mae_windows_pool_tracker" => {
            let path = required_str(&args, "path")?;
            let tags =
                args.get("tags")
                    .and_then(Value::as_array)
                    .map(|values| {
                        values
                            .iter()
                            .map(|value| {
                                value.as_str().map(str::to_string).ok_or_else(|| {
                                    anyhow!("each pool tracker tag must be a string")
                                })
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
            let show_free = args
                .get("show_free")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_pool_tracker(
                &image,
                &tags,
                show_free,
                max_results,
            )?)?
        }
        "mae_windows_impscan" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 500_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_impscan(&image, pid, max_results)?)?
        }
        "mae_windows_hashdump" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_hashdump(&image, max_results)?)?
        }
        "mae_hibinfo" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_hibinfo(&image))?
        }
        "mae_evtlogs" => {
            let path = required_str(&args, "path")?;
            let max_records = args
                .get("max_records")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_evtlogs(&image, max_records)?)?
        }
        "mae_hpakinfo" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_hpak_info(&image))?
        }
        "mae_hpakextract" => {
            let path = required_str(&args, "path")?;
            let destination = required_str(&args, "destination")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(export_hpak_physdump(&image, destination)?)?
        }
        "mae_vboxinfo" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_vbox_info(&image)?)?
        }
        "mae_qemuinfo" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_qemu_info(&image)?)?
        }
        "mae_vmwareinfo" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_vmware_info(&image)?)?
        }
        "mae_windows_lsadump" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_lsadump(&image, max_results)?)?
        }
        "mae_windows_cachedump" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_cachedump(&image, max_results)?)?
        }
        "mae_windows_command_lines" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_command_lines_with_pdb(
                &image,
                pid,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_envars" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_envars_with_pdb(
                &image,
                pid,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_userassist" => {
            let path = required_str(&args, "path")?;
            let hive_name = args.get("hive_name").and_then(Value::as_str);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_userassist(&image, hive_name, max_results)?)?
        }
        "mae_windows_shimcache" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_shimcache(&image, max_results)?)?
        }
        "mae_windows_shimcachemem" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_shimcache_mem(&image, max_results)?)?
        }
        "mae_windows_shellbags" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_shellbags(&image, max_results)?)?
        }
        "mae_windows_iehistory" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let include_deleted = args
                .get("include_deleted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let include_redirected = args
                .get("include_redirected")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_iehistory_with_options(
                &image,
                max_results,
                include_deleted,
                include_redirected,
            )?)?
        }
        "mae_windows_cmdscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_command_history(&image, max_results)?)?
        }
        "mae_windows_consoles" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_consoles(&image, max_results)?)?
        }
        "mae_windows_modules" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_modules_with_pdb(
                &image,
                pid,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_dlldump" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let base = args
                .get("base")
                .and_then(Value::as_str)
                .map(parse_address)
                .transpose()?;
            let regex = args.get("regex").and_then(Value::as_str);
            let ignore_case = args
                .get("ignore_case")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let output_directory = required_str(&args, "output_directory")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_dlldump(
                &image,
                pid,
                base,
                regex,
                ignore_case,
                output_directory,
                max_results,
            )?)?
        }
        "mae_dumpcerts" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let physical = args
                .get("physical")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let output_directory = args.get("output_directory").and_then(Value::as_str);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_dumpcerts(
                &image,
                pid,
                physical,
                max_results,
                output_directory.map(std::path::Path::new),
            )?)?
        }
        "mae_windows_kernel_modules" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_kernel_modules_with_pdb(
                &image,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_modscan" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_modscan(&image, max_results, pdb_path)?)?
        }
        "mae_windows_info" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_info(&image, pdb_path)?)?
        }
        "mae_windows_kdbgscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 4096) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_kdbgscan(&image, max_results)?)?
        }
        "mae_windows_idt_gdt" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_idt_gdt(&image)?)?
        }
        "mae_dump_windows_kernel_module" => {
            let path = required_str(&args, "path")?;
            let base = parse_address(required_str(&args, "base")?)?;
            let destination = required_str(&args, "destination")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_windows_kernel_module(&image, base, destination)?)?
        }
        "mae_windows_pedump" => {
            let path = required_str(&args, "path")?;
            let base = parse_address(required_str(&args, "base")?)?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let output_directory = required_str(&args, "output_directory")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_pe_dump(
                &image,
                base,
                pid,
                output_directory,
                max_results,
            )?)?
        }
        "mae_procdump" => {
            let path = required_str(&args, "path")?;
            let output_directory = required_str(&args, "output_directory")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_procdump(
                &image,
                pid,
                output_directory,
                max_results,
            )?)?
        }
        "mae_notepad" => {
            let path = required_str(&args, "path")?;
            let max_candidates = args
                .get("max_candidates")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_notepad(&image, max_candidates)?)?
        }
        "mae_windows_peb_masquerade" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_peb_masquerade(&image, pid, max_results)?)?
        }
        "mae_windows_hollow_processes" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_hollow_processes(&image, pid, max_results)?)?
        }
        "mae_windows_processghosting" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_processghosting(&image, max_results)?)?
        }
        "mae_windows_driver_objects" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_driver_objects(&image, max_results)?)?
        }
        "mae_windows_device_tree" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 250_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_device_tree(&image, max_results)?)?
        }
        "mae_windows_driver_irp" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_driver_irp(&image, max_results)?)?
        }
        "mae_windows_driver_module" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_driver_modules(&image, max_results)?)?
        }
        "mae_windows_handles" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_handles_with_pdb(
                &image,
                pid,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_files" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_files_with_pdb(&image, max_results, pdb_path)?)?
        }
        "mae_windows_mftscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let include_resident_data = args
                .get("include_resident_data")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            serde_json::to_value(scan_windows_mft_with_options(
                &image,
                max_results,
                include_resident_data,
            )?)?
        }
        "mae_windows_threads" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_threads_with_pdb(
                &image,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_suspended_threads" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_suspended_threads(&image, max_results)?)?
        }
        "mae_windows_orphan_kernel_threads" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_orphan_kernel_threads(&image, max_results)?)?
        }
        "mae_windows_debugregisters" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_debugregisters(&image, pid, max_results)?)?
        }
        "mae_windows_suspicious_threads" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_suspicious_threads(&image, pid, max_results)?)?
        }
        "mae_windows_mutants" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_mutants(&image, max_results)?)?
        }
        "mae_windows_getcellroutine" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_getcellroutine(&image, max_results)?)?
        }
        "mae_windows_registry_hives" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_registry_hives(&image, max_results)?)?
        }
        "mae_windows_hivelist" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_registry_hivelist(&image, max_results)?)?
        }
        "mae_windows_hivescan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_registry_hivescan(&image, max_results)?)?
        }
        "mae_windows_dump_registry" => {
            let path = required_str(&args, "path")?;
            let output_directory = required_str(&args, "output_directory")?;
            let hive_name = args.get("hive_name").and_then(Value::as_str);
            let max_hives = args
                .get("max_hives")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_windows_registry_hives(
                &image,
                output_directory,
                hive_name,
                max_hives,
            )?)?
        }
        "mae_windows_registry" => {
            let path = required_str(&args, "path")?;
            let hive_name = args.get("hive_name").and_then(Value::as_str);
            let key_path = args.get("key_path").and_then(Value::as_str);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let max_depth = args
                .get("max_depth")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(32) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_registry(
                &image,
                hive_name,
                key_path,
                max_results,
                max_depth,
            )?)?
        }
        "mae_windows_certificates" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let output_directory = args
                .get("output_directory")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_certificates(
                &image,
                max_results,
                output_directory,
            )?)?
        }
        "mae_windows_amcache" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_amcache(&image, max_results)?)?
        }
        "mae_windows_scheduled_tasks" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_scheduled_tasks(&image, max_results)?)?
        }
        "mae_windows_sessions" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_sessions(&image, pid, max_results)?)?
        }
        "mae_windows_windowstations" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_windowstations(&image, max_results)?)?
        }
        "mae_windows_desktops" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_desktops(&image, max_results)?)?
        }
        "mae_windows_deskscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_deskscan(&image, max_results)?)?
        }
        "mae_windows_windows" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_windows(&image, max_results)?)?
        }
        "mae_windows_screenshot" => {
            let path = required_str(&args, "path")?;
            let output_directory =
                std::path::PathBuf::from(required_str(&args, "output_directory")?);
            let max_desktops = args
                .get("max_desktops")
                .and_then(Value::as_u64)
                .unwrap_or(4096)
                .clamp(1, 4096) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_windows_screenshots(
                &image,
                &output_directory,
                max_desktops,
            )?)?
        }
        "mae_windows_wintree" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_wintree(&image, max_results)?)?
        }
        "mae_windows_gui_sessions" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_gui_sessions(&image, max_results)?)?
        }
        "mae_sockscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_sockscan(&image, max_results)?)?
        }
        "mae_windows_joblinks" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_joblinks_with_pdb(
                &image,
                pid,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_callbacks" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_callbacks_with_pdb(
                &image,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_services" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_services_with_pdb(
                &image,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_service_sids" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_service_sids(&image, max_results)?)?
        }
        "mae_windows_svc_diff" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_svc_diff(&image, max_results)?)?
        }
        "mae_windows_auditpol" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_auditpol(&image)?)?
        }
        "mae_windows_privileges" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_privileges(&image, pid, max_results)?)?
        }
        "mae_windows_sids" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_sids(&image, pid, max_results)?)?
        }
        "mae_windows_shutdown_time" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_shutdown_time(&image)?)?
        }
        "mae_windows_atoms" | "mae_atomscan" | "mae_atoms" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_atoms(&image, max_results)?)?
        }
        "mae_windows_gahti" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_gahti(&image)?)?
        }
        "mae_windows_userhandles" => {
            let path = required_str(&args, "path")?;
            let handle_type = args.get("type").and_then(Value::as_str);
            let include_free = args
                .get("include_free")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_user_handles(
                &image,
                handle_type,
                include_free,
                max_results,
            )?)?
        }
        "mae_windows_clipboard" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_clipboard(&image, max_results)?)?
        }
        "mae_windows_gditimers" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_gdi_timers(&image, max_results)?)?
        }
        "mae_windows_eventhooks" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_event_hooks(&image, max_results)?)?
        }
        "mae_windows_messagehooks" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_message_hooks(&image, max_results)?)?
        }
        "mae_windows_editbox" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_editbox(&image, max_results)?)?
        }
        "mae_windows_bigpools" | "mae_bigpagepools" => {
            let path = required_str(&args, "path")?;
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let tags = match args.get("tags") {
                None => Vec::new(),
                Some(value) => value
                    .as_array()
                    .ok_or_else(|| anyhow!("tags must be an array of four-byte strings"))?
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| anyhow!("each pool tag must be a string"))
                    })
                    .collect::<Result<Vec<_>>>()?,
            };
            let include_free = if name == "mae_bigpagepools" {
                true
            } else {
                args.get("include_free")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_bigpools_with_pdb(
                &image,
                &tags,
                include_free,
                max_results,
                pdb_path,
            )?)?
        }
        "mae_windows_bioskbd" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_bios_keyboard(&image)?)?
        }
        "mae_windows_ob_header_cookie" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_ob_header_cookie(&image)?)?
        }
        "mae_windows_mbrscan" => {
            let path = required_str(&args, "path")?;
            let max_candidates = args
                .get("max_candidates")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_mbrs(&image, max_candidates)?)?
        }
        "mae_windows_memory_regions" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let address = args
                .get("address")
                .and_then(Value::as_str)
                .map(parse_address)
                .transpose()?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_memory_regions_filtered(
                &image,
                pid,
                address,
                max_results,
            )?)?
        }
        "mae_windows_vad_walk" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_vad_walk(&image, pid, max_results)?)?
        }
        "mae_windows_memmap" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let dump_directory = args.get("dump_directory").and_then(Value::as_str);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(100_000)
                .clamp(1, 100_000) as usize;
            let max_dump_bytes_per_process = args
                .get("max_dump_bytes_per_process")
                .and_then(Value::as_u64)
                .unwrap_or(2 * 1024 * 1024 * 1024);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_memmap_with_dump(
                &image,
                pid,
                max_results,
                dump_directory.map(std::path::Path::new),
                max_dump_bytes_per_process,
            )?)?
        }
        "mae_windows_strings" => {
            let path = required_str(&args, "path")?;
            let strings_file = args.get("strings_file").and_then(Value::as_str);
            let pid = args.get("pid").and_then(Value::as_u64);
            let min_chars = args
                .get("min_chars")
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .clamp(2, 1024) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let ascii = args.get("ascii").and_then(Value::as_bool).unwrap_or(true);
            let utf16le = args.get("utf16le").and_then(Value::as_bool).unwrap_or(true);
            let image = MemoryImage::open(path)?;
            let report = if let Some(strings_file) = strings_file {
                scan_windows_strings_file(
                    &image,
                    std::path::Path::new(strings_file),
                    pid,
                    max_results,
                )?
            } else {
                scan_windows_strings(&image, pid, min_chars, max_results, ascii, utf16le)?
            };
            serde_json::to_value(report)?
        }
        "mae_windows_vad_dump" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("missing or invalid pid"))?;
            let start = required_str(&args, "start")?;
            let start = if let Some(hex) = start
                .strip_prefix("0x")
                .or_else(|| start.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)?
            } else {
                start.parse::<u64>()?
            };
            let output_directory = required_str(&args, "output_directory")?;
            let max_vad_size = args
                .get("max_vad_size")
                .and_then(Value::as_u64)
                .unwrap_or(1024 * 1024 * 1024)
                .clamp(1, 1024 * 1024 * 1024);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_windows_vad(
                &image,
                pid,
                start,
                output_directory,
                max_vad_size,
            )?)?
        }
        "mae_windows_dumpfiles" => {
            let path = required_str(&args, "path")?;
            let output_directory = required_str(&args, "output_directory")?;
            let max_vads = args
                .get("max_vads")
                .and_then(Value::as_u64)
                .unwrap_or(256)
                .clamp(1, 10_000) as usize;
            let max_vad_size = args
                .get("max_vad_size")
                .and_then(Value::as_u64)
                .unwrap_or(1024 * 1024 * 1024)
                .clamp(1, 1024 * 1024 * 1024);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_windows_mapped_files(
                &image,
                output_directory,
                max_vads,
                max_vad_size,
            )?)?
        }
        "mae_windows_vadregexscan" => {
            let path = required_str(&args, "path")?;
            let pattern = required_str(&args, "pattern")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_region_bytes = args
                .get("max_region_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(64 * 1024 * 1024)
                .clamp(4096, 64 * 1024 * 1024) as usize;
            let context_limit = args
                .get("context_limit")
                .and_then(Value::as_u64)
                .unwrap_or(128)
                .clamp(1, 1024 * 1024) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_vad_regex(
                &image,
                pid,
                pattern,
                max_region_bytes,
                context_limit,
                max_results,
            )?)?
        }
        "mae_windows_vadyarascan" => {
            let path = required_str(&args, "path")?;
            let source = required_str(&args, "rules")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let overlap = args
                .get("overlap")
                .and_then(Value::as_u64)
                .unwrap_or(1024 * 1024)
                .clamp(1, 16 * 1024 * 1024) as usize;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(30_000)
                .clamp(1, 600_000);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_vad_yara(
                &image,
                pid,
                source,
                max_results,
                overlap,
                timeout_ms,
            )?)?
        }
        "mae_windows_ssdt" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(4096)
                .clamp(1, 4096) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_ssdt(&image, max_results)?)?
        }
        "mae_windows_unloaded_modules" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1024)
                .clamp(1, 1024) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_unloaded_modules(&image, max_results)?)?
        }
        "mae_windows_kpcrs" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(256)
                .clamp(1, 256) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_kpcrs(&image, max_results)?)?
        }
        "mae_windows_timers" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 250_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_timers(&image, max_results)?)?
        }
        "mae_windows_symlinkscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_symlinks(&image, max_results)?)?
        }
        "mae_windows_malfind" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let dump_directory = args
                .get("dump_directory")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_malfind_with_dump(
                &image,
                max_results,
                dump_directory,
            )?)?
        }
        "mae_windows_network" | "mae_windows_netscan" | "mae_windows_netstat" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_network(&image, pid, max_results)?)?
        }
        "mae_windows_connections" | "mae_windows_connscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            if name == "mae_windows_connections" {
                serde_json::to_value(scan_windows_connections(&image, max_results)?)?
            } else {
                serde_json::to_value(scan_windows_connscan(&image, max_results)?)?
            }
        }
        "mae_linux_threads" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_threads(&image, max_results)?)?
        }
        "mae_linux_processes" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_processes(&image, max_results)?)?
        }
        "mae_linux_pslist" => {
            let path = required_str(&args, "path")?;
            let pids = args
                .get("pids")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|value| {
                            value
                                .as_u64()
                                .and_then(|pid| u32::try_from(pid).ok())
                                .context("pids must contain unsigned 32-bit integers")
                        })
                        .collect::<anyhow::Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let threads = args
                .get("threads")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let decorate_comm = args
                .get("decorate_comm")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dump = args.get("dump").and_then(Value::as_bool).unwrap_or(false);
            let output_directory = args
                .get("output_directory")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            if dump && output_directory.is_none() {
                anyhow::bail!("output_directory is required when dump is true");
            }
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_pslist_with_dump(
                &image,
                &pids,
                threads,
                decorate_comm,
                max_results,
                dump,
                output_directory,
            )?)?
        }
        "mae_linux_psscan" => {
            let path = required_str(&args, "path")?;
            let pids = args
                .get("pids")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|value| {
                            value
                                .as_u64()
                                .and_then(|pid| u32::try_from(pid).ok())
                                .context("pids must contain unsigned 32-bit integers")
                        })
                        .collect::<anyhow::Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_psscan(&image, &pids, max_results)?)?
        }
        "mae_linux_pslist_cache" => {
            let path = required_str(&args, "path")?;
            let pids = args
                .get("pids")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|value| {
                            value
                                .as_u64()
                                .and_then(|pid| u32::try_from(pid).ok())
                                .context("pids must contain unsigned 32-bit integers")
                        })
                        .collect::<anyhow::Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let unallocated = args
                .get("unallocated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_pslist_cache(
                &image,
                &pids,
                max_results,
                unallocated,
            )?)?
        }
        "mae_linux_capabilities" => {
            let path = required_str(&args, "path")?;
            let pids = args
                .get("pids")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|value| {
                            value
                                .as_u64()
                                .and_then(|pid| u32::try_from(pid).ok())
                                .context("pids must contain unsigned 32-bit integers")
                        })
                        .collect::<anyhow::Result<Vec<_>>>()
                })
                .transpose()?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_capabilities(
                &image,
                pids.as_deref().filter(|pids| !pids.is_empty()),
                max_results,
            )?)?
        }
        "mae_linux_strings" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid") {
                Some(value) => Some(
                    u32::try_from(
                        value
                            .as_u64()
                            .ok_or_else(|| anyhow!("pid must be a non-negative integer"))?,
                    )
                    .map_err(|_| anyhow!("pid exceeds the supported u32 range"))?,
                ),
                None => None,
            };
            let min_chars = args
                .get("min_chars")
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .clamp(2, 1024) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let encoding = args
                .get("encoding")
                .and_then(Value::as_str)
                .unwrap_or("both");
            let (ascii, utf16le) = match encoding {
                "ascii" => (true, false),
                "utf16le" => (false, true),
                "both" => (true, true),
                _ => return Err(anyhow!("encoding must be ascii, utf16le, or both")),
            };
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_strings(
                &image,
                pid,
                min_chars,
                max_results,
                ascii,
                utf16le,
            )?)?
        }
        "mae_linux_iomem" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let volatility2 = args
                .get("volatility2")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = MemoryImage::open(path)?;
            let report = if volatility2 {
                scan_linux_iomem_volatility2(&image, max_results)?
            } else {
                scan_linux_iomem(&image, max_results)?
            };
            serde_json::to_value(report)?
        }
        "mae_linux_network_interfaces" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_network_interfaces(&image, max_results)?)?
        }
        "mae_linux_boottime" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_boottime(&image)?)?
        }
        "mae_linux_kthreads" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_kthreads(&image, max_results)?)?
        }
        "mae_linux_kallsyms" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let sources = LinuxKallsymsSources::from_selection_flags(
                args.get("core").and_then(Value::as_bool).unwrap_or(false),
                args.get("modules")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                args.get("ftrace").and_then(Value::as_bool).unwrap_or(false),
                args.get("bpf").and_then(Value::as_bool).unwrap_or(false),
            );
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_kallsyms_with_sources(
                &image,
                max_results,
                sources,
            )?)?
        }
        "mae_linux_vmcoreinfo" => {
            let path = required_str(&args, "path")?;
            let max_entries = args
                .get("max_entries")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_vmcoreinfo(&image, max_entries))?
        }
        "mae_linux_elfs" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .map(|pid| pid as u32);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let dump_directory = args
                .get("dump_directory")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_elfs_with_dump(
                &image,
                pid,
                max_results,
                dump_directory,
            )?)?
        }
        "mae_regex_scan" => {
            let path = required_str(&args, "path")?;
            let pattern = required_str(&args, "pattern")?;
            let max_size = args
                .get("max_size")
                .and_then(Value::as_u64)
                .unwrap_or(128)
                .clamp(1, 1_048_576) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(regex_scan_image(&image, pattern, max_size, max_results)?)?
        }
        "mae_patcher" => {
            let path = required_str(&args, "path")?;
            let patch_file = required_str(&args, "patch_file")?;
            let max_pages = args
                .get("max_pages")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_MAX_PAGES)
                .clamp(1, 100_000_000);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_patcher(&image, patch_file, max_pages)?)?
        }
        "mae_yara_scan" => {
            let path = required_str(&args, "path")?;
            let source = required_str(&args, "rules")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let overlap = args
                .get("overlap")
                .and_then(Value::as_u64)
                .unwrap_or(1_048_576)
                .clamp(1, 16_777_216) as usize;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(30_000)
                .clamp(1, 600_000);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_yara_image(
                &image,
                source,
                max_results,
                overlap,
                timeout_ms,
            )?)?
        }
        "mae_linux_vmaregexscan" => {
            let path = required_str(&args, "path")?;
            let pattern = required_str(&args, "pattern")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_size = args
                .get("max_size")
                .and_then(Value::as_u64)
                .unwrap_or(128)
                .clamp(1, 1_048_576) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_vma_regex(
                &image,
                &tasks,
                pid,
                pattern,
                max_size,
                max_results,
            )?)?
        }
        "mae_linux_vmayarascan" => {
            let path = required_str(&args, "path")?;
            let source = required_str(&args, "rules")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let overlap = args
                .get("overlap")
                .and_then(Value::as_u64)
                .unwrap_or(1_048_576)
                .clamp(1, 16_777_216) as usize;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(30_000)
                .clamp(1, 600_000);
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_vma_yara(
                &image,
                &tasks,
                pid,
                source,
                max_results,
                overlap,
                timeout_ms,
            )?)?
        }
        "mae_linux_library_list" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_library_list(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_plthook" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_plthook(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_apihooks" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_apihooks(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_librarydump" => {
            let path = required_str(&args, "path")?;
            let output_directory = std::path::Path::new(required_str(&args, "output_directory")?);
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_librarydump(
                &image,
                output_directory,
                pid,
                max_results,
            )?)?
        }
        "mae_linux_procdump" => {
            let path = required_str(&args, "path")?;
            let output_directory = std::path::Path::new(required_str(&args, "output_directory")?);
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_procdump(
                &image,
                output_directory,
                pid,
                max_results,
            )?)?
        }
        "mae_linux_ldrmodules" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_ldrmodules(&image, pid, max_results)?)?
        }
        "mae_linux_ptrace" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_ptrace(&image, &tasks, max_results)?)?
        }
        "mae_linux_pidhashtable" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_pidhashtable(&image, &tasks, max_results)?)?
        }
        "mae_linux_psxview" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_psxview(&image, max_results)?)?
        }
        "mae_linux_check_creds" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_check_credentials(&image, &tasks, max_results)?)?
        }
        "mae_linux_malfind" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let dump_directory = args
                .get("dump_directory")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_malfind_with_dump(
                &image,
                &tasks,
                pid,
                max_results,
                dump_directory,
            )?)?
        }
        "mae_linux_check_idt" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_check_idt_with_tasks(&image, &tasks)?)?
        }
        "mae_linux_check_syscall" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_check_syscall_with_tasks(&image, &tasks)?)?
        }
        "mae_linux_check_evt_arm" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_check_evt_arm(&image)?)?
        }
        "mae_linux_check_syscall_arm" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_check_syscall_arm(&image)?)?
        }
        "mae_linux_check_tty" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_check_tty(&image, max_results)?)?
        }
        "mae_linux_tracepoints" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 250_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_tracepoints(&image, max_results)?)?
        }
        "mae_linux_ftrace" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_ftrace(&image, max_results)?)?
        }
        "mae_linux_perf_events" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 500_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_perf_events(&image, max_results)?)?
        }
        "mae_linux_ebpf" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_ebpf(&image, max_results)?)?
        }
        "mae_linux_check_afinfo" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_check_afinfo_with_tasks(&image, &tasks)?)?
        }
        "mae_linux_check_fops" => {
            let path = required_str(&args, "path")?;
            let inode = args
                .get("inode")
                .map(|value| match value {
                    Value::String(address) => parse_address(address),
                    Value::Number(address) => address
                        .as_u64()
                        .ok_or_else(|| anyhow!("inode must be an unsigned address")),
                    _ => Err(anyhow!("inode must be a decimal or hexadecimal address")),
                })
                .transpose()?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_check_fops(&image, inode, max_results)?)?
        }
        "mae_linux_check_inline_kernel" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_check_inline_kernel(&image, max_results)?)?
        }
        "mae_linux_hidden_modules" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_hidden_modules(&image, max_results)?)?
        }
        "mae_linux_keyboard_notifiers" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_keyboard_notifiers(&image, max_results)?)?
        }
        "mae_linux_pstree" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let pids = args
                .get("pid")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_u64)
                        .filter_map(|value| u32::try_from(value).ok())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let threads = args
                .get("threads")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let decorate_comm = args
                .get("decorate_comm")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_process_tree_with_options(
                &image,
                max_results,
                &pids,
                threads,
                decorate_comm,
            )?)?
        }
        "mae_windows_pstree" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let physical = args
                .get("physical")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pdb_path = args
                .get("pdb_path")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let pids = args
                .get("pid")
                .and_then(Value::as_array)
                .map(|values| values.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
                .unwrap_or_default();
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_process_tree_with_filters(
                &image,
                max_results,
                physical,
                pdb_path,
                &pids,
            )?)?
        }
        "mae_macos_pstree" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_process_tree(&image, max_results)?)?
        }
        "mae_macos_processes" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_processes(&image, max_results, None)?)?
        }
        "mae_macos_memdump" => {
            let path = required_str(&args, "path")?;
            let output_dir = required_str(&args, "output_dir")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_processes = args
                .get("max_processes")
                .and_then(Value::as_u64)
                .unwrap_or(16)
                .clamp(1, 100_000) as usize;
            let max_bytes = args
                .get("max_bytes_per_process")
                .and_then(Value::as_u64)
                .unwrap_or(536_870_912)
                .clamp(1, 2_147_483_647);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_process_memory(
                &image,
                pid,
                Path::new(output_dir),
                max_processes,
                max_bytes,
                None,
            )?)?
        }
        "mae_macos_devfs" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_devfs(&image, max_results, None)?)?
        }
        "mae_macos_librarydump" => {
            let path = required_str(&args, "path")?;
            let output_dir = required_str(&args, "output_dir")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let base = args
                .get("base")
                .and_then(Value::as_str)
                .map(parse_address)
                .transpose()?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_libraries(
                &image,
                Path::new(output_dir),
                pid,
                base,
                max_results,
                None,
            )?)?
        }
        "mae_macos_procdump" => {
            let path = required_str(&args, "path")?;
            let output_dir = required_str(&args, "output_dir")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_processes = args
                .get("max_processes")
                .and_then(Value::as_u64)
                .unwrap_or(16)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_process_executables(
                &image,
                pid,
                Path::new(output_dir),
                max_processes,
                None,
            )?)?
        }
        "mae_macos_moddump" => {
            let path = required_str(&args, "path")?;
            let output_dir = required_str(&args, "output_dir")?;
            let regex = args.get("regex").and_then(Value::as_str);
            let ignore_case = args
                .get("ignore_case")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(16)
                .clamp(1, 4096) as usize;
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(268_435_456)
                .clamp(1, 268_435_456);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_modules(
                &image,
                regex,
                ignore_case,
                Path::new(output_dir),
                max_results,
                max_bytes,
                None,
            )?)?
        }
        "mae_macos_lsmod" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_lsmod(&image, max_results, None)?)?
        }
        "mae_macos_lsmod_iokit" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_lsmod_iokit(&image, max_results, None)?)?
        }
        "mae_macos_notifiers" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_notifiers(&image, max_results, None)?)?
        }
        "mae_macos_gkextmap" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_gkextmap(&image, max_results, None)?)?
        }
        "mae_macos_ip_filters" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 24_576) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_ip_filters(&image, max_results, None)?)?
        }
        "mae_macos_interest_handlers" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_interest_handlers(&image, max_results, None)?)?
        }
        "mae_macos_kernel_classes" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_kernel_classes(&image, max_results, None)?)?
        }
        "mae_macos_mounts" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 4096) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_mounts(&image, max_results, None)?)?
        }
        "mae_macos_sysctl" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_sysctl(&image, max_results, None)?)?
        }
        "mae_macos_kauth" => {
            let path = required_str(&args, "path")?;
            let max_scopes = args
                .get("max_scopes")
                .and_then(Value::as_u64)
                .unwrap_or(4096)
                .clamp(1, 4096) as usize;
            let max_listeners = args
                .get("max_listeners")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 61_440) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_kauth(&image, max_scopes, max_listeners, None)?)?
        }
        "mae_macos_process_arguments" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_process_arguments(
                &image,
                pid,
                max_results,
                None,
            )?)?
        }
        "mae_macos_kevents" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_kevents(&image, pid, max_results, None)?)?
        }
        "mae_macos_threads" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_threads(&image, pid, max_results, None)?)?
        }
        "mae_macos_tasks" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_tasks(&image, max_results, None)?)?
        }
        "mae_macos_psxview" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_psxview(&image, max_results, None)?)?
        }
        "mae_macos_pid_hash" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_pid_hash(&image, max_results, None)?)?
        }
        "mae_macos_pgrp_hash" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_pgrp_hash(&image, max_results, None)?)?
        }
        "mae_macos_sessions" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_sessions(&image, max_results, None)?)?
        }
        "mae_macos_orphan_threads" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_orphan_threads(&image, max_results, None)?)?
        }
        "mae_macos_lsof" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_lsof(&image, pid, max_results, None)?)?
        }
        "mae_macos_list_files" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_list_files(&image, max_results, None)?)?
        }
        "mae_macos_dump_file" => {
            let path = required_str(&args, "path")?;
            let vnode_address = parse_address(required_str(&args, "vnode_address")?)?;
            let output = Path::new(required_str(&args, "output")?);
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(1_073_741_824);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_file(
                &image,
                vnode_address,
                output,
                max_bytes,
                None,
            )?)?
        }
        "mae_macos_recover_filesystem" => {
            let path = required_str(&args, "path")?;
            let output_dir = Path::new(required_str(&args, "output_dir")?);
            let max_files = args
                .get("max_files")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 16_384) as usize;
            let max_file_bytes = args
                .get("max_file_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(268_435_456);
            let max_total_bytes = args
                .get("max_total_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(1_073_741_824);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(recover_macos_filesystem(
                &image,
                output_dir,
                max_files,
                max_file_bytes,
                max_total_bytes,
                None,
            )?)?
        }
        "mae_macos_list_zones" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 4096) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_list_zones(&image, max_results, None)?)?
        }
        "mae_macos_dead_procs" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_dead_processes(&image, max_results, None)?)?
        }
        "mae_macos_dead_vnodes" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_dead_vnodes(&image, max_results, None)?)?
        }
        "mae_macos_dead_sockets" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_dead_sockets(&image, max_results, None)?)?
        }
        "mae_macos_check_mig_table" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_check_mig_table(&image, None)?)?
        }
        "mae_macos_check_fop" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 50_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_check_fop(&image, max_results, None)?)?
        }
        "mae_macos_check_syscall_shadow" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_check_syscall_shadow(&image, None)?)?
        }
        "mae_macos_kernel_tables" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_kernel_tables(&image, max_results, None)?)?
        }
        "mae_macos_kernel_apihooks" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_kernel_api_hooks(&image, max_results, None)?)?
        }
        "mae_macos_socket_filters" => {
            let path = required_str(&args, "path")?;
            let max_filters = args
                .get("max_filters")
                .and_then(Value::as_u64)
                .unwrap_or(4096)
                .clamp(1, 4096) as usize;
            let max_handlers = args
                .get("max_handlers")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 61_440) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_socket_filters(
                &image,
                max_filters,
                max_handlers,
                None,
            )?)?
        }
        "mae_macos_trustedbsd" => {
            let path = required_str(&args, "path")?;
            let max_policies = args
                .get("max_policies")
                .and_then(Value::as_u64)
                .unwrap_or(4096)
                .clamp(1, 4096) as usize;
            let max_handlers = args
                .get("max_handlers")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_trustedbsd(
                &image,
                max_policies,
                max_handlers,
                None,
            )?)?
        }
        "mae_macos_timers" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 65_536) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_timers(&image, max_results, None)?)?
        }
        "mae_macos_vfsevents" => {
            let path = required_str(&args, "path")?;
            let max_watchers = args
                .get("max_watchers")
                .and_then(Value::as_u64)
                .unwrap_or(256)
                .clamp(1, 256) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_vfsevents(&image, max_watchers, None)?)?
        }
        "mae_macos_bash" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_bash(&image, pid, max_results, None)?)?
        }
        "mae_macos_bash_hash" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let scan_all = args
                .get("scan_all_processes")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_bash_hash(
                &image,
                pid,
                scan_all,
                max_results,
                None,
            )?)?
        }
        "mae_macos_version" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_version(&image, max_results)?)?
        }
        "mae_macos_profile" | "mae_macos_get_profile" | "mae_macos_find_aslr_shift" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_profile(&image, None)?)?
        }
        "mae_macos_machine_info" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_machine_info(&image, None)?)?
        }
        "mae_macos_boot_args" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_boot_args(&image, None)?)?
        }
        "mae_macos_calendar" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_calendar(&image, max_results))?
        }
        "mae_macos_contacts" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_contacts(&image, pid, max_results, None)?)?
        }
        "mae_macos_compressed_swap" => {
            let path = required_str(&args, "path")?;
            let output_directory = Path::new(required_str(&args, "output_directory")?);
            let max_pages = args
                .get("max_pages")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let max_output_bytes = args
                .get("max_output_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(268_435_456)
                .clamp(4096, 1_073_741_824);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_compressed_swap(
                &image,
                output_directory,
                max_pages,
                max_output_bytes,
                None,
            )?)?
        }
        "mae_macos_notes" => {
            let path = required_str(&args, "path")?;
            let output_directory = Path::new(required_str(&args, "output_directory")?);
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_notes(
                &image,
                pid,
                &output_directory,
                max_results,
                None,
            )?)?
        }
        "mae_macos_adium" => {
            let path = required_str(&args, "path")?;
            let output_directory = Path::new(required_str(&args, "output_directory")?);
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let wide = args.get("wide").and_then(Value::as_bool).unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_adium_messages(
                &image,
                pid,
                output_directory,
                wide,
                max_results,
                None,
            )?)?
        }
        "mae_macos_keychain" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_keychain(&image, pid, max_results, None)?)?
        }
        "mae_macos_process_environment" | "mae_macos_bash_env" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_process_environment(
                &image,
                pid,
                max_results,
                None,
            )?)?
        }
        "mae_macos_memory_regions" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_memory_regions(&image, pid, max_results, None)?)?
        }
        "mae_macos_dump_map" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_i64)
                .and_then(|pid| i32::try_from(pid).ok())
                .context("pid must be an i32")?;
            let map_start = args
                .get("map_start")
                .and_then(Value::as_u64)
                .context("map_start must be a nonnegative integer")?;
            let output = std::path::Path::new(required_str(&args, "output")?);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_macos_memory_map(&image, pid, map_start, output, None)?)?
        }
        "mae_macos_strings" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => Some(i32::try_from(pid).context("pid must fit in i32")?),
                None => None,
            };
            let min_chars = args
                .get("min_chars")
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .clamp(2, 1024) as usize;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let (ascii, utf16le) = match args
                .get("encoding")
                .and_then(Value::as_str)
                .unwrap_or("both")
            {
                "ascii" => (true, false),
                "utf16le" => (false, true),
                "both" => (true, true),
                _ => return Err(anyhow!("encoding must be ascii, utf16le, or both")),
            };
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_strings(
                &image,
                pid,
                min_chars,
                max_results,
                ascii,
                utf16le,
                None,
            )?)?
        }
        "mae_macos_malfind" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let dump_directory = args
                .get("dump_directory")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_malfind_with_dump(
                &image,
                pid,
                max_results,
                None,
                dump_directory,
            )?)?
        }
        "mae_macos_dyld_maps" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_dyld_maps(&image, pid, max_results, None)?)?
        }
        "mae_macos_apihooks" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_api_hooks(&image, pid, max_results, None)?)?
        }
        "mae_macos_ldrmodules" => {
            let path = required_str(&args, "path")?;
            let pid = match args.get("pid").and_then(Value::as_i64) {
                Some(pid) => {
                    Some(i32::try_from(pid).context("pid must fit in a signed 32-bit integer")?)
                }
                None => None,
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_ldrmodules(&image, pid, max_results, None)?)?
        }
        "mae_macos_network" => {
            let path = required_str(&args, "path")?;
            let pid_filter = args
                .get("pid")
                .and_then(Value::as_i64)
                .and_then(|pid| i32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_network_filtered(
                &image,
                pid_filter,
                max_results,
                None,
            )?)?
        }
        "mae_macos_list_raw" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_list_raw(&image, max_results, None)?)?
        }
        "mae_macos_arp" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_arp(&image, max_results, None)?)?
        }
        "mae_macos_routes" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_routes(&image, max_results, None)?)?
        }
        "mae_macos_dmesg" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_dmesg(&image, max_results, None)?)?
        }
        "mae_macos_ifconfig" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_ifconfig(&image, max_results, None)?)?
        }
        "mae_linux_process_memory" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_process_memory(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_psaux" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_psaux(&image, pid, max_results)?)?
        }
        "mae_linux_process_hollow" => {
            let path = required_str(&args, "path")?;
            let base_address = parse_address(required_str(&args, "base")?)?;
            let known_good = required_str(&args, "known_good")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_process_hollow(
                &image,
                base_address,
                known_good,
                pid,
                max_results,
            )?)?
        }
        "mae_linux_dynamic_env" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_dynamic_environment(
                &image,
                &tasks,
                pid,
                max_results,
            )?)?
        }
        "mae_linux_envars" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_envars(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_bash_env" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_bash_environment(
                &image,
                &tasks,
                pid,
                max_results,
            )?)?
        }
        "mae_linux_psenv" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_psenv(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_process_spoofing" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_process_spoofing(&image, pid, max_results)?)?
        }
        "mae_linux_bash_history" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_bash_history(&image, pid, max_results)?)?
        }
        "mae_linux_bash_hash" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_bash_hash(&image, pid, max_results)?)?
        }
        "mae_linux_dmesg" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_dmesg(&image)?)?
        }
        "mae_linux_slabinfo" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_slabinfo(&image, max_results)?)?
        }
        "mae_linux_mount_cache" | "mae_linux_mount" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let include_unallocated = args
                .get("unallocated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_mount_cache(
                &image,
                max_results,
                include_unallocated,
            )?)?
        }
        "mae_linux_truecrypt_passphrase" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_truecrypt_passphrases(&image, max_results)?)?
        }
        "mae_linux_dentry_cache" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let include_unallocated = args
                .get("unallocated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_dentry_cache_with_options(
                &image,
                max_results,
                include_unallocated,
            )?)?
        }
        "mae_linux_vma_cache" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let include_unallocated = args
                .get("unallocated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_vma_cache(
                &image,
                max_results,
                include_unallocated,
            )?)?
        }
        "mae_linux_sk_buff_cache" => {
            let path = required_str(&args, "path")?;
            let output_directory = std::path::Path::new(required_str(&args, "output_directory")?);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let include_unallocated = args
                .get("unallocated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_sk_buff_cache(
                &image,
                output_directory,
                max_results,
                include_unallocated,
            )?)?
        }
        "mae_linux_pkt_queues" => {
            let path = required_str(&args, "path")?;
            let output_directory = std::path::Path::new(required_str(&args, "output_directory")?);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_pkt_queues(
                &image,
                output_directory,
                max_results,
            )?)?
        }
        "mae_linux_list_raw" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_list_raw(&image, max_results)?)?
        }
        "mae_linux_memory_regions" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_memory_regions(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_maps" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let addresses = args
                .get("addresses")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_u64)
                .collect::<Vec<_>>();
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_maps(&image, pid, &addresses, max_results)?)?
        }
        "mae_linux_proc_maps_rb" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .map(|pid| u32::try_from(pid).context("pid must be an unsigned 32-bit integer"))
                .transpose()?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_proc_maps_rb(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_proc_maps" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .map(|pid| u32::try_from(pid).context("pid must be an unsigned 32-bit integer"))
                .transpose()?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_proc_maps(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_dump_map" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok())
                .ok_or_else(|| anyhow!("pid must be a positive 32-bit integer"))?;
            let start = match args.get("start") {
                Some(Value::String(value)) => parse_address(value)?,
                Some(Value::Number(value)) => value
                    .as_u64()
                    .ok_or_else(|| anyhow!("start must be an unsigned address"))?,
                _ => return Err(anyhow!("start must be a decimal or hexadecimal address")),
            };
            let destination = required_str(&args, "destination")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_linux_memory_map(&image, pid, start, destination)?)?
        }
        "mae_linux_dump_maps" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok())
                .ok_or_else(|| anyhow!("pid must be a positive 32-bit integer"))?;
            let output_directory = required_str(&args, "output_directory")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_linux_process_maps(
                &image,
                pid,
                output_directory,
                max_results,
            )?)?
        }
        "mae_linux_memmap" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_memmap(&image, &tasks, pid, max_results)?)?
        }
        "mae_linux_file_descriptors" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_file_descriptors(
                &image,
                &tasks,
                pid,
                max_results,
            )?)?
        }
        "mae_linux_lsof" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let files_only = args
                .get("files_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_lsof(&image, pid, files_only, max_results)?)?
        }
        "mae_linux_kernel_opened_files" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|pid| u32::try_from(pid).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_kernel_opened_files(
                &image,
                &tasks,
                pid,
                max_results,
            )?)?
        }
        "mae_linux_getcwd" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_getcwd(&image, max_results)?)?
        }
        "mae_linux_cpuinfo" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(256)
                .clamp(1, 256) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_cpuinfo(&image, max_results)?)?
        }
        "mae_linux_info_regs" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_info_regs(&image, max_results)?)?
        }
        "mae_linux_process_stack" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .map(|pid| u32::try_from(pid).context("pid must fit in an unsigned 32-bit integer"))
                .transpose()?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_process_stack(&image, pid, max_results)?)?
        }
        "mae_linux_fbdev" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(32)
                .clamp(1, 32) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_fbdev(&image, None, max_results)?)?
        }
        "mae_export_linux_framebuffers" => {
            let path = required_str(&args, "path")?;
            let destination = required_str(&args, "destination")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(32)
                .clamp(1, 32) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_fbdev(
                &image,
                Some(std::path::Path::new(destination)),
                max_results,
            )?)?
        }
        "mae_linux_pscallstack" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .map(|pid| u32::try_from(pid).context("pid must fit in an unsigned 32-bit integer"))
                .transpose()?;
            let include_unresolved = args
                .get("include_unresolved")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_pscallstack(
                &image,
                pid,
                include_unresolved,
                max_results,
            )?)?
        }
        "mae_linux_route_cache" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_route_cache(&image, max_results)?)?
        }
        "mae_linux_find_file" => {
            let path = required_str(&args, "path")?;
            let path_filter = args.get("path_filter").and_then(Value::as_str);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_find_files(
                &image,
                &tasks,
                max_results,
                path_filter,
            )?)?
        }
        "mae_linux_page_cache" => {
            let path = required_str(&args, "path")?;
            let inode_address = required_str(&args, "inode_address")?;
            let inode_address = parse_address(inode_address)?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(4096)
                .clamp(1, 65_536) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_page_cache(
                &image,
                &tasks,
                inode_address,
                max_results,
            )?)?
        }
        "mae_linux_recover_fs" => {
            let path = required_str(&args, "path")?;
            let destination = required_str(&args, "destination")?;
            let max_files = args
                .get("max_files")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_recover_fs(&image, destination, max_files)?)?
        }
        "mae_linux_tmpfs" => {
            let path = required_str(&args, "path")?;
            let destination = args
                .get("destination")
                .and_then(Value::as_str)
                .map(std::path::Path::new);
            let superblock_index = args
                .get("superblock_index")
                .and_then(Value::as_u64)
                .and_then(|index| usize::try_from(index).ok());
            let max_files = args
                .get("max_files")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 10_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_tmpfs(
                &image,
                destination,
                superblock_index,
                max_files,
            )?)?
        }
        "mae_export_linux_cached_file" => {
            let path = required_str(&args, "path")?;
            let inode_address = parse_address(required_str(&args, "inode_address")?)?;
            let destination = required_str(&args, "destination")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(4096)
                .clamp(1, 65_536) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(export_linux_page_cache(
                &image,
                &tasks,
                inode_address,
                destination,
                max_results,
            )?)?
        }
        "mae_linux_modules" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_lsmod(&image, max_results)?)?
        }
        "mae_linux_modxview" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_modxview(&image, max_results)?)?
        }
        "mae_linux_module_extract" => {
            let path = required_str(&args, "path")?;
            let core_base = parse_address(required_str(&args, "core_base")?)?;
            let destination = required_str(&args, "destination")?;
            let format = args.get("format").and_then(Value::as_str).unwrap_or("elf");
            let image = MemoryImage::open(path)?;
            match format {
                "elf" => {
                    serde_json::to_value(dump_linux_module_elf(&image, core_base, destination)?)?
                }
                "raw" => {
                    serde_json::to_value(export_linux_module_core(&image, core_base, destination)?)?
                }
                _ => anyhow::bail!("format must be either elf or raw"),
            }
        }
        "mae_linux_moddump" => {
            let path = required_str(&args, "path")?;
            let core_base = parse_address(required_str(&args, "core_base")?)?;
            let destination = required_str(&args, "destination")?;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(dump_linux_module_elf(&image, core_base, destination)?)?
        }
        "mae_linux_check_modules" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_check_modules(&image, max_results)?)?
        }
        "mae_linux_netfilter" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_netfilter(&image, max_results)?)?
        }
        "mae_linux_tcp" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_tcp(&image, max_results)?)?
        }
        "mae_linux_udp" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_udp(&image, max_results)?)?
        }
        "mae_linux_netscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_network(&image, max_results)?)?
        }
        "mae_linux_netstat" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_netstat(&image, max_results)?)?
        }
        "mae_linux_sockstat" => {
            let path = required_str(&args, "path")?;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok());
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_sockstat(&image, pid, max_results)?)?
        }
        "mae_linux_sockscan" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_sockscan(&image, max_results)?)?
        }
        "mae_linux_unix_sockets" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let descriptors = scan_linux_file_descriptors(&image, &tasks, None, 100_000)?;
            serde_json::to_value(scan_linux_unix_sockets_with_descriptors(
                &image,
                &tasks,
                &descriptors,
                max_results,
            )?)?
        }
        "mae_list_extractors" => json!({"extractors":registry()}),
        other => return Err(anyhow!("unknown tool: {other}")),
    };
    let text = tool_result_text(name, &output);
    Ok(json!({
        "content":[{"type":"text","text":text}],
        "structuredContent":output,
        "isError":false
    }))
}

fn tool_result_text(name: &str, output: &Value) -> String {
    let mut fields = vec![format!("MAE {name}")];
    if let Some(status) = output.get("status").and_then(Value::as_str) {
        fields.push(format!("status={status}"));
    }
    if let Some(family) = output
        .get("os_assessment")
        .and_then(|assessment| assessment.get("family"))
        .and_then(Value::as_str)
    {
        fields.push(format!("os_family={family}"));
    }
    if let Some(summaries) = output.get("artifact_summaries").and_then(Value::as_array) {
        fields.push(format!("extractor_summaries={}", summaries.len()));
        let incomplete = summaries
            .iter()
            .filter(|summary| {
                summary
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|status| status != "found")
                    || summary
                        .get("truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
            })
            .count();
        fields.push(format!("summaries_needing_review={incomplete}"));
    } else if let Some(count) = output.get("count").and_then(Value::as_u64) {
        fields.push(format!("count={count}"));
    } else if let Some(count) = output.get("difference_count").and_then(Value::as_u64) {
        fields.push(format!("differences={count}"));
    } else {
        const ROW_COLLECTIONS: &[&str] = &[
            "tasks",
            "processes",
            "command_lines",
            "variables",
            "modules",
            "sockets",
            "tcp_sockets",
            "udp_sockets",
            "unix_sockets",
            "packet_sockets",
            "ip_sockets",
            "regions",
            "handles",
            "files",
            "mutants",
            "services",
            "artifacts",
            "strings",
            "matches",
            "extractors",
            "entries",
            "hives",
            "threads",
            "atoms",
            "keys",
            "processors",
            "handlers",
            "memory_only",
            "registry_only",
            "mismatches",
        ];
        if let Some((field, rows)) = ROW_COLLECTIONS.iter().find_map(|field| {
            output
                .get(*field)
                .and_then(Value::as_array)
                .map(|rows| (*field, rows))
        }) {
            fields.push(format!("{field}={}", rows.len()));
        }
    }
    if let Some(truncated) = output.get("truncated").and_then(Value::as_bool) {
        fields.push(format!("truncated={truncated}"));
    }
    if let Some(size) = output.get("size_bytes").and_then(Value::as_u64) {
        fields.push(format!("size_bytes={size}"));
    }
    if let Some(format) = output.get("format").and_then(Value::as_str) {
        fields.push(format!("format={format}"));
    }
    if name == "mae_linux_find_file" {
        if let Some(count) = output.get("pathless_inode_count").and_then(Value::as_u64) {
            fields.push(format!("pathless_inode_count={count}"));
        }
        let examples = output
            .get("files")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|file| file.get("path").is_some_and(Value::is_null))
            .take(3)
            .filter_map(|file| {
                let inode = file.get("inode_number")?.as_u64()?;
                let address = file.get("inode_kernel_address")?.as_u64()?;
                let size = file.get("size_bytes").and_then(Value::as_u64);
                let aliases = file
                    .get("dentry_alias_names")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .take(3)
                    .collect::<Vec<_>>();
                let alias_text = if aliases.is_empty() {
                    String::new()
                } else {
                    format!(":aliases={}", aliases.join("|"))
                };
                Some(format!(
                    "inode={inode}@0x{address:x}:size={}{}",
                    size.map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                    alias_text
                ))
            })
            .collect::<Vec<_>>();
        if !examples.is_empty() {
            fields.push(format!("pathless_examples=[{}]", examples.join(",")));
        }
        let namespace_examples = output
            .get("files")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|file| {
                let namespaces = file
                    .get("mount_namespace_addresses")?
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_u64)
                    .take(2)
                    .map(|address| format!("0x{address:x}"))
                    .collect::<Vec<_>>();
                let process_ids = file
                    .get("namespace_process_ids")?
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_u64)
                    .take(4)
                    .map(|pid| pid.to_string())
                    .collect::<Vec<_>>();
                if namespaces.is_empty() || process_ids.is_empty() {
                    return None;
                }
                let identity = file
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        file.get("inode_number")
                            .and_then(Value::as_u64)
                            .map(|inode| format!("inode={inode}"))
                    })?;
                Some(format!(
                    "{}:mount_ns={}:pids={}",
                    identity,
                    namespaces.join("|"),
                    process_ids.join("|")
                ))
            })
            .take(2)
            .collect::<Vec<_>>();
        if !namespace_examples.is_empty() {
            fields.push(format!(
                "namespace_examples=[{}]",
                namespace_examples.join(",")
            ));
        }
    }
    fields.push("Detailed evidence is in structuredContent.".to_string());
    if name == "mae_windows_pslist" {
        for (field, label) in [
            ("active_list_status", "active_list_status"),
            ("active_process_count", "active_process_count"),
            ("unknown_candidate_count", "unknown_candidate_count"),
            ("candidate_count", "candidate_count"),
        ] {
            if let Some(value) = output.get(field).and_then(Value::as_str) {
                fields.push(format!("{label}={value}"));
            } else if let Some(value) = output.get(field).and_then(Value::as_u64) {
                fields.push(format!("{label}={value}"));
            }
        }
        let examples = output
            .get("processes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(4)
            .filter_map(|process| {
                Some(format!(
                    "offset={}:pid={}:ppid={}:name={}:threads={}:handles={}:session={}:wow64={}:create_time={}:exit_time={}",
                    process
                        .get("offset")
                        .and_then(Value::as_u64)
                        .map_or_else(|| "unavailable".into(), |v| format!("0x{v:x}")),
                    process.get("pid")?.as_u64()?,
                    process.get("ppid")?.as_u64()?,
                    process.get("image_name")?.as_str()?,
                    process
                        .get("threads")
                        .and_then(Value::as_u64)
                        .map_or_else(|| "unavailable".into(), |v| v.to_string()),
                    process
                        .get("handles")
                        .and_then(Value::as_u64)
                        .map_or_else(|| "unavailable".into(), |v| v.to_string()),
                    process
                        .get("session_id")
                        .and_then(Value::as_u64)
                        .map_or_else(|| "unavailable".into(), |v| v.to_string()),
                    process
                        .get("wow64")
                        .and_then(Value::as_bool)
                        .map_or_else(|| "unavailable".into(), |v| v.to_string()),
                    process
                        .get("create_time")
                        .and_then(Value::as_str)
                        .unwrap_or("unavailable"),
                    process
                        .get("exit_time")
                        .and_then(Value::as_str)
                        .unwrap_or("unavailable")
                ))
            })
            .collect::<Vec<_>>();
        if !examples.is_empty() {
            fields.push(format!("active_process_examples=[{}]", examples.join(",")));
        }
        if let Some(diagnostic) = output.get("active_list_diagnostic").and_then(Value::as_str) {
            fields.push(format!(
                "active_list_diagnostic={}",
                diagnostic.chars().take(240).collect::<String>()
            ));
        }
    }
    if name == "mae_windows_processes" {
        if let Some(count) = output.get("candidate_count").and_then(Value::as_u64) {
            fields.push(format!("candidate_count={count}"));
        }
        if let Some(pid) = output.get("process_filter").and_then(Value::as_u64) {
            fields.push(format!("process_filter={pid}"));
        }
        if let Some(layout) = output.get("selected_layout").and_then(Value::as_str) {
            fields.push(format!("layout={layout}"));
        }
        if let Some(status) = output.get("active_list_status").and_then(Value::as_str) {
            fields.push(format!("active_list_status={status}"));
        }
        if let Some(count) = output.get("active_list_count").and_then(Value::as_u64) {
            fields.push(format!("active_list_count={count}"));
        }
        if let Some(diagnostic) = output.get("active_list_diagnostic").and_then(Value::as_str) {
            let diagnostic = diagnostic.chars().take(240).collect::<String>();
            fields.push(format!("active_list_diagnostic={diagnostic}"));
        }
        let examples = output
            .get("processes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(4)
            .filter_map(|process| {
                Some(format!(
                    "pid={}:name={}:active_list_member={}",
                    process.get("pid")?.as_u64()?,
                    process.get("image_name")?.as_str()?,
                    process
                        .get("active_list_member")
                        .map_or("unknown", |value| {
                            if value == true {
                                "true"
                            } else if value == false {
                                "false"
                            } else {
                                "unknown"
                            }
                        })
                ))
            })
            .collect::<Vec<_>>();
        if !examples.is_empty() {
            fields.push(format!("process_examples=[{}]", examples.join(",")));
        }
    }
    fields.join("; ")
}

fn required_str<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("{key} must be a non-empty string"))
}

fn parse_address(value: &str) -> Result<u64> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(value.parse()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_echoes_requested_protocol_and_advertises_tools() {
        let value = initialize_result(&json!({"protocolVersion":"2025-06-18"}));
        assert_eq!(value["protocolVersion"], "2025-06-18");
        assert!(value["capabilities"]["tools"].is_object());
    }

    #[test]
    fn tool_text_summarizes_without_copying_record_payloads() {
        let output = json!({
            "status": "found",
            "tasks": [{"pid": 1, "comm": "sensitive-large-record"}],
            "truncated": false
        });
        let text = tool_result_text("mae_linux_processes", &output);
        assert!(text.contains("status=found"));
        assert!(text.contains("tasks=1"));
        assert!(text.contains("structuredContent"));
        assert!(!text.contains("sensitive-large-record"));
    }

    #[test]
    fn tool_text_reports_analysis_coverage_summary() {
        let output = json!({
            "status": "incomplete",
            "os_assessment": {"family": "windows"},
            "artifact_summaries": [
                {"status": "found", "truncated": false},
                {"status": "incomplete", "truncated": false}
            ]
        });
        let text = tool_result_text("mae_analyze_image", &output);
        assert!(text.contains("status=incomplete"));
        assert!(text.contains("os_family=windows"));
        assert!(text.contains("extractor_summaries=2"));
        assert!(text.contains("summaries_needing_review=1"));
    }

    #[test]
    fn windows_process_text_keeps_filtered_candidate_and_active_list_evidence() {
        let output = json!({
            "status": "found",
            "candidate_count": 192,
            "process_filter": 4,
            "selected_layout": "PDB-derived AMD64 EPROCESS",
            "active_list_status": "incomplete",
            "active_list_count": 138,
            "active_list_diagnostic": "invalid pointer in reciprocal list",
            "processes": [{
                "pid": 4,
                "image_name": "System",
                "active_list_member": true
            }]
        });
        let text = tool_result_text("mae_windows_processes", &output);
        assert!(text.contains("candidate_count=192"), "{text}");
        assert!(text.contains("process_filter=4"), "{text}");
        assert!(text.contains("active_list_status=incomplete"), "{text}");
        assert!(text.contains("active_list_count=138"), "{text}");
        assert!(text.contains("invalid pointer"), "{text}");
        assert!(
            text.contains("pid=4:name=System:active_list_member=true"),
            "{text}"
        );
    }

    #[test]
    fn find_file_tool_text_exposes_pathless_inode_follow_up_addresses() {
        let output = json!({
            "status": "incomplete",
            "pathless_inode_count": 7,
            "files": [
                {"path":"/etc/passwd","inode_number":1,"inode_kernel_address":4096},
                {"path":null,"inode_number":42,"inode_kernel_address":8192,"size_bytes":123,"dentry_alias_names":["cache.bin"]}
            ]
        });
        let text = tool_result_text("mae_linux_find_file", &output);
        assert!(text.contains("pathless_inode_count=7"), "{text}");
        assert!(text.contains("inode=42@0x2000:size=123"), "{text}");
        assert!(text.contains("aliases=cache.bin"), "{text}");
    }

    #[test]
    fn find_file_tool_text_exposes_bounded_mount_namespace_process_examples() {
        let output = json!({
            "status": "found",
            "pathless_inode_count": 0,
            "files": [{
                "path":"/etc/passwd",
                "mount_namespace_addresses":[4096,8192,12288],
                "namespace_process_ids":[852,902,903,904,905]
            }]
        });
        let text = tool_result_text("mae_linux_find_file", &output);
        assert!(
            text.contains(
                "namespace_examples=[/etc/passwd:mount_ns=0x1000|0x2000:pids=852|902|903|904]"
            ),
            "{text}"
        );
        assert!(!text.contains("0x3000") && !text.contains("905"), "{text}");
    }

    #[test]
    fn codex_tools_are_focused_and_declared() {
        let tools = tool_definitions();
        let names: Vec<_> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"mae_analyze_image"));
        assert!(names.contains(&"mae_isf_info"));
        assert!(names.contains(&"mae_search_memory"));
        assert!(names.contains(&"mae_windows_userassist"));
        assert!(names.contains(&"mae_windows_shimcache"));
        assert!(names.contains(&"mae_windows_shellbags"));
        assert!(names.contains(&"mae_windows_iehistory"));
        assert!(names.contains(&"mae_windows_impscan"));
        assert!(names.contains(&"mae_windows_api_hooks"));
        assert!(names.contains(&"mae_windows_direct_system_calls"));
        assert!(names.contains(&"mae_windows_malware_direct_system_calls"));
        assert!(names.contains(&"mae_windows_indirect_system_calls"));
        assert!(names.contains(&"mae_windows_malware_indirect_system_calls"));
        assert!(names.contains(&"mae_windows_etwpatch"));
        assert!(names.contains(&"mae_windows_unhooked_system_calls"));
        assert!(names.contains(&"mae_windows_malware_unhooked_system_calls"));
        assert!(names.contains(&"mae_windows_pe_symbols"));
        assert!(names.contains(&"mae_windows_skeleton_key_check"));
        assert!(names.contains(&"mae_windows_pool_scan"));
        assert!(names.contains(&"mae_windows_objtypescan"));
        assert_eq!(names.len(), 97);
        assert!(names.contains(&"mae_macos_network"));
        assert!(names.contains(&"mae_macos_version"));
        assert!(names.contains(&"mae_macos_machine_info"));
        assert!(names.contains(&"mae_macos_boot_args"));
        assert!(names.contains(&"mae_linux_dmesg"));
        assert!(names.contains(&"mae_linux_slabinfo"));
        assert!(names.contains(&"mae_linux_dentry_cache"));
        assert!(names.contains(&"mae_linux_vma_cache"));
        assert!(names.contains(&"mae_linux_sk_buff_cache"));
        assert!(names.contains(&"mae_linux_pkt_queues"));
        assert!(names.contains(&"mae_linux_librarydump"));
        assert!(names.contains(&"mae_linux_vmayarascan"));
        assert!(names.contains(&"mae_windows_vadyarascan"));
        assert!(names.contains(&"mae_list_extractors"));
        assert!(names.contains(&"mae_windows_processes"));
        assert!(names.contains(&"mae_windows_command_lines"));
        assert!(names.contains(&"mae_windows_envars"));
        assert!(names.contains(&"mae_windows_cmdscan"));
        assert!(names.contains(&"mae_windows_consoles"));
        assert!(names.contains(&"mae_windows_modules"));
        assert!(names.contains(&"mae_windows_kernel_modules"));
        assert!(names.contains(&"mae_windows_driver_objects"));
        assert!(names.contains(&"mae_windows_handles"));
        assert!(names.contains(&"mae_windows_files"));
        assert!(names.contains(&"mae_windows_threads"));
        assert!(names.contains(&"mae_windows_mutants"));
        assert!(names.contains(&"mae_windows_registry_hives"));
        assert!(names.contains(&"mae_windows_registry"));
        assert!(names.contains(&"mae_windows_services"));
        assert!(names.contains(&"mae_windows_auditpol"));
        assert!(names.contains(&"mae_windows_privileges"));
        assert!(names.contains(&"mae_windows_sids"));
        assert!(names.contains(&"mae_windows_shutdown_time"));
        assert!(names.contains(&"mae_windows_atoms"));
        assert!(names.contains(&"mae_atomscan"));
        assert!(names.contains(&"mae_atoms"));
        assert!(names.contains(&"mae_macos_contacts"));
        assert!(names.contains(&"mae_macos_notes"));
        assert!(names.contains(&"mae_macos_adium"));
        assert!(names.contains(&"mae_macos_keychain"));
        assert_eq!(names.len(), 82);
        assert!(names.contains(&"mae_windows_memory_regions"));
        assert!(names.contains(&"mae_windows_malfind"));
        assert!(names.contains(&"mae_windows_network"));
        assert!(names.contains(&"mae_linux_processes"));
        assert!(names.contains(&"mae_macos_processes"));
        assert!(names.contains(&"mae_macos_process_arguments"));
        assert!(names.contains(&"mae_macos_bash"));
        assert!(names.contains(&"mae_macos_bash_hash"));
        assert!(names.contains(&"mae_macos_process_environment"));
        assert!(names.contains(&"mae_macos_memory_regions"));
        assert!(names.contains(&"mae_macos_dyld_maps"));
        let linux_processes = tools
            .iter()
            .find(|tool| tool["name"] == "mae_linux_processes")
            .unwrap();
        assert_eq!(
            linux_processes["inputSchema"]["properties"]["max_results"]["default"],
            10_000
        );
        assert!(names.contains(&"mae_linux_process_memory"));
        assert!(names.contains(&"mae_linux_dynamic_env"));
        assert!(names.contains(&"mae_linux_bash_env"));
        assert!(names.contains(&"mae_linux_bash_history"));
        assert!(names.contains(&"mae_linux_bash_hash"));
        assert!(names.contains(&"mae_linux_dmesg"));
        assert!(names.contains(&"mae_read_process_memory"));
        assert!(names.contains(&"mae_linux_memory_regions"));
        assert!(names.contains(&"mae_linux_fbdev"));
        assert!(names.contains(&"mae_export_linux_framebuffers"));
        assert!(names.contains(&"mae_linux_pscallstack"));
        assert!(names.contains(&"mae_linux_file_descriptors"));
        assert!(names.contains(&"mae_linux_kernel_opened_files"));
        assert!(names.contains(&"mae_linux_find_file"));
        assert!(names.contains(&"mae_linux_page_cache"));
        assert!(names.contains(&"mae_linux_recover_fs"));
        assert!(names.contains(&"mae_export_linux_cached_file"));
        let cache_export = tools
            .iter()
            .find(|tool| tool["name"] == "mae_export_linux_cached_file")
            .unwrap();
        assert_eq!(cache_export["annotations"]["readOnlyHint"], false);
        assert!(names.contains(&"mae_linux_modules"));
        assert!(names.contains(&"mae_linux_module_extract"));
        assert!(names.contains(&"mae_linux_tcp"));
        assert!(names.contains(&"mae_linux_udp"));
        assert!(names.contains(&"mae_linux_unix_sockets"));
        assert!(names.contains(&"mae_file_artifacts"));
        assert!(names.contains(&"mae_export_file_artifact"));
        assert!(
            tools
                .iter()
                .find(|tool| tool["name"] == "mae_export_file_artifact")
                .is_some_and(|tool| tool["annotations"]["readOnlyHint"] == false)
        );
    }
}
