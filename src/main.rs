use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use mae::analysis::save_analysis_report;
use mae::banners::extract_banners;
use mae::extractors::registry;
use mae::file_artifacts::{export_file_artifact, scan_file_artifacts};
use mae::framework_info::framework_info;
use mae::hpak::{export_hpak_physdump, scan_hpak_info};
use mae::image::{MemoryImage, inspect_image};
use mae::isf_info::inspect_isf;
use mae::layer_writer::{DEFAULT_BLOCK_SIZE, list_layers, write_layer};
use mae::linux_arm_checks::{scan_linux_check_evt_arm, scan_linux_check_syscall_arm};
use mae::linux_arp::scan_linux_arp;
use mae::linux_aslr_shift::scan_linux_aslr_shift;
use mae::linux_banner::extract_linux_banners;
use mae::linux_bash_history::{scan_linux_bash_hash, scan_linux_bash_history};
use mae::linux_boottime::scan_linux_boottime;
use mae::linux_capabilities::scan_linux_capabilities;
use mae::linux_check_afinfo::scan_linux_check_afinfo;
use mae::linux_check_creds::scan_linux_check_credentials;
use mae::linux_check_fops::scan_linux_check_fops;
use mae::linux_check_idt::scan_linux_check_idt;
use mae::linux_check_inline_kernel::scan_linux_check_inline_kernel;
use mae::linux_check_modules::scan_linux_check_modules;
use mae::linux_check_syscall::scan_linux_check_syscall;
use mae::linux_check_tty::scan_linux_check_tty;
use mae::linux_cpuinfo::scan_linux_cpuinfo;
use mae::linux_dentry_cache::scan_linux_dentry_cache_with_options;
use mae::linux_dmesg::scan_linux_dmesg;
use mae::linux_dynamic_env::{scan_linux_bash_environment, scan_linux_dynamic_environment};
use mae::linux_ebpf::scan_linux_ebpf;
use mae::linux_elfs::scan_linux_elfs_with_dump;
use mae::linux_envars::scan_linux_envars;
use mae::linux_fbdev::scan_linux_fbdev;
use mae::linux_file_descriptors::scan_linux_file_descriptors;
use mae::linux_find_file::scan_linux_find_files;
use mae::linux_ftrace::scan_linux_ftrace;
use mae::linux_getcwd::scan_linux_getcwd;
use mae::linux_hidden_modules::scan_linux_hidden_modules;
use mae::linux_info_regs::scan_linux_info_regs;
use mae::linux_iomem::{scan_linux_iomem, scan_linux_iomem_volatility2};
use mae::linux_kallsyms::{LinuxKallsymsSources, scan_linux_kallsyms_with_sources};
use mae::linux_kernel_opened_files::scan_linux_kernel_opened_files;
use mae::linux_keyboard_notifiers::scan_linux_keyboard_notifiers;
use mae::linux_kthreads::scan_linux_kthreads;
use mae::linux_ldrmodules::scan_linux_ldrmodules;
use mae::linux_lime_info::scan_linux_lime_info;
use mae::linux_list_raw::scan_linux_list_raw;
use mae::linux_lsof::scan_linux_lsof;
use mae::linux_malfind::scan_linux_malfind_with_dump;
use mae::linux_maps::scan_linux_maps;
use mae::linux_memory_regions::{
    dump_linux_memory_map, dump_linux_process_maps, scan_linux_apihooks, scan_linux_library_list,
    scan_linux_librarydump, scan_linux_memmap, scan_linux_memory_regions, scan_linux_plthook,
    scan_linux_proc_maps, scan_linux_proc_maps_rb, scan_linux_procdump, scan_linux_vma_regex,
};
use mae::linux_module_extract::{dump_linux_module_elf, export_linux_module_core};
use mae::linux_modules::scan_linux_lsmod;
use mae::linux_modxview::scan_linux_modxview;
use mae::linux_mount_cache::scan_linux_mount_cache;
use mae::linux_netfilter::scan_linux_netfilter;
use mae::linux_netstat::scan_linux_netstat;
use mae::linux_network::{scan_linux_network, scan_linux_tcp, scan_linux_udp};
use mae::linux_network_interfaces::scan_linux_network_interfaces;
use mae::linux_page_cache::{export_linux_page_cache, scan_linux_page_cache};
use mae::linux_perf_events::scan_linux_perf_events;
use mae::linux_pidhashtable::scan_linux_pidhashtable;
use mae::linux_pkt_queues::scan_linux_pkt_queues;
use mae::linux_process_hollow::scan_linux_process_hollow;
use mae::linux_process_memory::scan_linux_process_memory;
use mae::linux_process_spoofing::scan_linux_process_spoofing;
use mae::linux_process_stack::scan_linux_process_stack;
use mae::linux_processes::scan_linux_processes;
use mae::linux_psaux::scan_linux_psaux;
use mae::linux_pscallstack::scan_linux_pscallstack;
use mae::linux_psenv::scan_linux_psenv;
use mae::linux_pslist::scan_linux_pslist_with_dump;
use mae::linux_pslist_cache::scan_linux_pslist_cache;
use mae::linux_psscan::scan_linux_psscan;
use mae::linux_psxview::scan_linux_psxview;
use mae::linux_ptrace::scan_linux_ptrace;
use mae::linux_recover_fs::scan_linux_recover_fs;
use mae::linux_route_cache::scan_linux_route_cache;
use mae::linux_sk_buff_cache::scan_linux_sk_buff_cache;
use mae::linux_slabinfo::scan_linux_slabinfo;
use mae::linux_sockscan::scan_linux_sockscan;
use mae::linux_sockstat::scan_linux_sockstat;
use mae::linux_strings::scan_linux_strings;
use mae::linux_threads::scan_linux_threads;
use mae::linux_tmpfs::scan_linux_tmpfs;
use mae::linux_tracepoints::scan_linux_tracepoints;
use mae::linux_truecrypt::scan_linux_truecrypt_passphrases;
use mae::linux_unix_sockets::scan_linux_unix_sockets_with_descriptors;
use mae::linux_vma_cache::scan_linux_vma_cache;
use mae::linux_vma_yara::scan_linux_vma_yara;
use mae::linux_vmcoreinfo::scan_linux_vmcoreinfo;
use mae::machoinfo::scan_macho_info;
use mae::macos_adium::dump_macos_adium_messages;
use mae::macos_api_hooks::scan_macos_api_hooks;
use mae::macos_arp::scan_macos_arp;
use mae::macos_bash::scan_macos_bash;
use mae::macos_bash_hash::scan_macos_bash_hash;
use mae::macos_boot_args::scan_macos_boot_args;
use mae::macos_calendar::scan_macos_calendar;
use mae::macos_check_fop::scan_macos_check_fop;
use mae::macos_check_mig_table::scan_macos_check_mig_table;
use mae::macos_check_syscall_shadow::scan_macos_check_syscall_shadow;
use mae::macos_compressed_swap::dump_macos_compressed_swap;
use mae::macos_contacts::scan_macos_contacts;
use mae::macos_dead_procs::scan_macos_dead_processes;
use mae::macos_dead_sockets::scan_macos_dead_sockets;
use mae::macos_dead_vnodes::scan_macos_dead_vnodes;
use mae::macos_devfs::scan_macos_devfs;
use mae::macos_dmesg::scan_macos_dmesg;
use mae::macos_dump_file::dump_macos_file;
use mae::macos_dump_map::dump_macos_memory_map;
use mae::macos_dyld_maps::scan_macos_dyld_maps;
use mae::macos_gkextmap::scan_macos_gkextmap;
use mae::macos_ifconfig::scan_macos_ifconfig;
use mae::macos_interest_handlers::scan_macos_interest_handlers;
use mae::macos_ip_filters::scan_macos_ip_filters;
use mae::macos_kauth::scan_macos_kauth;
use mae::macos_kernel_api_hooks::scan_macos_kernel_api_hooks;
use mae::macos_kernel_classes::scan_macos_kernel_classes;
use mae::macos_kernel_tables::scan_macos_kernel_tables;
use mae::macos_kevents::scan_macos_kevents;
use mae::macos_keychain::scan_macos_keychain;
use mae::macos_ldrmodules::scan_macos_ldrmodules;
use mae::macos_librarydump::dump_macos_libraries;
use mae::macos_list_files::scan_macos_list_files;
use mae::macos_list_raw::scan_macos_list_raw;
use mae::macos_list_zones::scan_macos_list_zones;
use mae::macos_lsmod::scan_macos_lsmod;
use mae::macos_lsmod_iokit::scan_macos_lsmod_iokit;
use mae::macos_lsof::scan_macos_lsof;
use mae::macos_machine_info::scan_macos_machine_info;
use mae::macos_malfind::scan_macos_malfind_with_dump;
use mae::macos_memdump::dump_macos_process_memory;
use mae::macos_memory_regions::scan_macos_memory_regions;
use mae::macos_moddump::dump_macos_modules;
use mae::macos_mounts::scan_macos_mounts;
use mae::macos_network::scan_macos_network_filtered;
use mae::macos_notes::dump_macos_notes;
use mae::macos_notifiers::scan_macos_notifiers;
use mae::macos_orphan_threads::scan_macos_orphan_threads;
use mae::macos_pgrp_hash::scan_macos_pgrp_hash;
use mae::macos_pid_hash::scan_macos_pid_hash;
use mae::macos_procdump::dump_macos_process_executables;
use mae::macos_process_arguments::scan_macos_process_arguments;
use mae::macos_process_environment::scan_macos_process_environment;
use mae::macos_processes::scan_macos_processes;
use mae::macos_profile::scan_macos_profile;
use mae::macos_psxview::scan_macos_psxview;
use mae::macos_recover_filesystem::recover_macos_filesystem;
use mae::macos_routes::scan_macos_routes;
use mae::macos_sessions::scan_macos_sessions;
use mae::macos_socket_filters::scan_macos_socket_filters;
use mae::macos_strings::scan_macos_strings;
use mae::macos_sysctl::scan_macos_sysctl;
use mae::macos_tasks::scan_macos_tasks;
use mae::macos_threads::scan_macos_threads;
use mae::macos_timers::scan_macos_timers;
use mae::macos_trustedbsd::scan_macos_trustedbsd;
use mae::macos_version::scan_macos_version;
use mae::macos_vfsevents::scan_macos_vfsevents;
use mae::patcher::scan_patcher;
use mae::process_memory_read::read_process_memory;
use mae::process_tree::{
    ProcessTreeResult, scan_linux_process_tree_with_options, scan_macos_process_tree,
    scan_windows_process_tree_with_filters,
};
use mae::regex_scan::regex_scan_image;
use mae::search::{SearchEncoding, search_image};
use mae::strings::{StringEncoding, extract_image_strings};
use mae::timeline::scan_timeline;
use mae::vmcore_info::{scan_qemu_info, scan_vbox_info};
use mae::vmscan::scan_vmscan;
use mae::vmware_info::scan_vmware_info;
use mae::windows_amcache::scan_windows_amcache;
use mae::windows_api_hooks::scan_windows_api_hooks;
use mae::windows_atoms::scan_windows_atoms;
use mae::windows_auditpol::scan_windows_auditpol;
use mae::windows_bigpools::scan_windows_bigpools_with_pdb;
use mae::windows_bioskbd::scan_windows_bios_keyboard;
use mae::windows_cachedump::scan_windows_cachedump;
use mae::windows_callbacks::scan_windows_callbacks_with_pdb;
use mae::windows_certificates::scan_windows_certificates;
use mae::windows_clipboard::scan_windows_clipboard;
use mae::windows_command_history::scan_windows_command_history;
use mae::windows_command_lines::scan_windows_command_lines_with_pdb;
use mae::windows_consoles::scan_windows_consoles;
use mae::windows_debugregisters::scan_windows_debugregisters;
use mae::windows_device_tree::scan_windows_device_tree;
use mae::windows_direct_syscalls::{scan_windows_direct_syscalls, scan_windows_indirect_syscalls};
use mae::windows_dlldump::scan_windows_dlldump;
use mae::windows_driver_irp::scan_windows_driver_irp;
use mae::windows_driver_module::scan_windows_driver_modules;
use mae::windows_driver_objects::scan_windows_driver_objects;
use mae::windows_dumpcerts::scan_windows_dumpcerts;
use mae::windows_editbox::scan_windows_editbox;
use mae::windows_envars::scan_windows_envars_with_pdb;
use mae::windows_etwpatch::scan_windows_etwpatch;
use mae::windows_event_hooks::scan_windows_event_hooks;
use mae::windows_evtlogs::scan_windows_evtlogs;
use mae::windows_files::scan_windows_files_with_pdb;
use mae::windows_gahti::scan_windows_gahti;
use mae::windows_gdi_timers::scan_windows_gdi_timers;
use mae::windows_getcellroutine::scan_windows_getcellroutine;
use mae::windows_gui_sessions::scan_windows_gui_sessions;
use mae::windows_handles::scan_windows_handles_with_pdb;
use mae::windows_hashdump::scan_windows_hashdump;
use mae::windows_hibinfo::scan_windows_hibinfo;
use mae::windows_hollow_processes::scan_windows_hollow_processes;
use mae::windows_iat::scan_windows_iat;
use mae::windows_idt_gdt::scan_windows_idt_gdt;
use mae::windows_iehistory::scan_windows_iehistory_with_options;
use mae::windows_impscan::scan_windows_impscan;
use mae::windows_info::scan_windows_info;
use mae::windows_joblinks::scan_windows_joblinks_with_pdb;
use mae::windows_kdbgscan::scan_windows_kdbgscan;
use mae::windows_kernel_modules::{
    dump_windows_kernel_module, scan_windows_kernel_modules_with_pdb, scan_windows_modscan,
};
use mae::windows_kpcrs::scan_windows_kpcrs;
use mae::windows_lsadump::scan_windows_lsadump;
use mae::windows_malfind::scan_windows_malfind_with_dump;
use mae::windows_mbrscan::scan_windows_mbrs;
use mae::windows_memmap::{scan_windows_memmap, scan_windows_memmap_with_dump};
use mae::windows_memory_regions::{scan_windows_memory_regions_filtered, scan_windows_vad_walk};
use mae::windows_message_hooks::scan_windows_message_hooks;
use mae::windows_mftscan::scan_windows_mft_with_options;
use mae::windows_modules::scan_windows_modules_with_pdb;
use mae::windows_multiscan::scan_windows_multiscan;
use mae::windows_mutants::scan_windows_mutants;
use mae::windows_network::{scan_windows_connections, scan_windows_connscan, scan_windows_network};
use mae::windows_notepad::scan_windows_notepad;
use mae::windows_objtypescan::scan_windows_objtypescan;
use mae::windows_orphan_kernel_threads::scan_windows_orphan_kernel_threads;
use mae::windows_pe_symbols::scan_windows_pe_symbols_from_source;
use mae::windows_peb_masquerade::scan_windows_peb_masquerade;
use mae::windows_pedump::scan_windows_pe_dump;
use mae::windows_pool_peek::scan_windows_pool_peek;
use mae::windows_pool_scan::scan_windows_pool_with_pdb;
use mae::windows_pool_tracker::scan_windows_pool_tracker;
use mae::windows_privileges::scan_windows_privileges;
use mae::windows_procdump::scan_windows_procdump;
use mae::windows_processes::{scan_windows_processes, scan_windows_processes_with_pdb};
use mae::windows_processghosting::scan_windows_processghosting;
use mae::windows_pslist::scan_windows_pslist;
use mae::windows_psscan::scan_windows_psscan;
use mae::windows_psxview::scan_windows_psxview;
use mae::windows_raw2dmp::convert_windows_raw_to_dmp;
use mae::windows_registry::{dump_windows_registry_hives, scan_windows_registry};
use mae::windows_registry_hives::{
    WindowsRegistryHiveResult, scan_windows_registry_hivelist, scan_windows_registry_hives,
    scan_windows_registry_hivescan,
};
use mae::windows_scheduled_tasks::scan_windows_scheduled_tasks;
use mae::windows_screenshot::dump_windows_screenshots;
use mae::windows_service_sids::scan_windows_service_sids;
use mae::windows_services::scan_windows_services_with_pdb;
use mae::windows_sessions::scan_windows_sessions;
use mae::windows_shellbags::scan_windows_shellbags;
use mae::windows_shimcache::scan_windows_shimcache;
use mae::windows_shimcache_mem::scan_windows_shimcache_mem;
use mae::windows_shutdown_time::scan_windows_shutdown_time;
use mae::windows_sids::scan_windows_sids;
use mae::windows_skeleton_key_check::scan_windows_skeleton_key_check;
use mae::windows_sockscan::scan_windows_sockscan;
use mae::windows_ssdt::scan_windows_ssdt;
use mae::windows_statistics::scan_windows_statistics;
use mae::windows_strings::{scan_windows_strings, scan_windows_strings_file};
use mae::windows_suspended_threads::scan_windows_suspended_threads;
use mae::windows_suspicious_threads::scan_windows_suspicious_threads;
use mae::windows_svc_diff::scan_windows_svc_diff;
use mae::windows_symbols::inspect_windows_symbols;
use mae::windows_symlinkscan::scan_windows_symlinks;
use mae::windows_threads::scan_windows_threads_with_pdb;
use mae::windows_timers::scan_windows_timers;
use mae::windows_truecrypt::scan_windows_truecrypt_passphrases;
use mae::windows_truecrypt_master::scan_windows_truecrypt_master_keys;
use mae::windows_truecrypt_summary::scan_windows_truecrypt_summary;
use mae::windows_unhooked_syscalls::scan_windows_unhooked_syscalls;
use mae::windows_unloaded_modules::scan_windows_unloaded_modules;
use mae::windows_user_handles::scan_windows_user_handles;
use mae::windows_userassist::scan_windows_userassist;
use mae::windows_vad_dump::{dump_windows_mapped_files, dump_windows_vad};
use mae::windows_vad_regex_scan::scan_windows_vad_regex;
use mae::windows_vad_yara_scan::scan_windows_vad_yara;
use mae::windows_verinfo::scan_windows_verinfo;
use mae::windows_virtmap::scan_windows_virtmap;
use mae::windows_win10cookie::scan_windows_ob_header_cookie;
use mae::windows_windows::{scan_windows_windows, scan_windows_wintree};
use mae::windows_windowstations::{
    scan_windows_deskscan, scan_windows_desktops, scan_windows_windowstations,
};
use mae::yara_scan::scan_yara_image;
use mae::{analyze_image, mcp};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "mae",
    version,
    about = "Fast, evidence-first memory analysis for Codex"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect a Volatility 3 ISF profile and count its symbols and type definitions.
    IsfInfo {
        profile: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Report the header and memory segments from a supported Mach-O dump.
    #[command(name = "machoinfo")]
    MachOInfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Identify an image format and report its size.
    Inspect {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Open an interactive, bounded shell for inspecting an image's physical layer.
    #[command(aliases = ["linux-volshell", "linux_volshell", "mac-volshell", "mac_volshell"])]
    Volshell { image: PathBuf },
    /// List or export the primary memory layer as a flat file.
    #[command(name = "layerwriter")]
    LayerWriter {
        image: PathBuf,
        /// List the available memory layer and its mapped range.
        #[arg(long, conflicts_with = "output")]
        list: bool,
        /// Output file (created only if it does not already exist).
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Number of source bytes copied per write operation.
        #[arg(long, default_value_t = DEFAULT_BLOCK_SIZE)]
        block_size: usize,
        #[arg(long)]
        json: bool,
    },
    /// List MAE build information and registered extractors.
    FrameworkInfo {
        #[arg(long)]
        json: bool,
    },
    /// Save a JSON snapshot of the image and its primary memory layer configuration.
    #[command(alias = "configwriter")]
    ConfigWriter {
        image: PathBuf,
        /// Directory in which to create config.json (or config.extra).
        #[arg(long, default_value = ".", value_name = "DIR")]
        output_directory: PathBuf,
        /// Include mapped regions, format evidence, and the extractor inventory.
        #[arg(long)]
        extra: bool,
        #[arg(long)]
        json: bool,
    },
    /// Scan mapped physical pages for validated Intel VMCS structures.
    Vmscan {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Run a general analysis and the OS-specific artifact extractors MAE supports.
    Analyze {
        image: PathBuf,
        #[arg(long)]
        json: bool,
        /// Save a versioned JSON analysis snapshot to a new file without overwriting.
        #[arg(long, value_name = "PATH")]
        save: Option<PathBuf>,
    },
    /// Search for an exact string in memory.
    Search {
        image: PathBuf,
        query: String,
        #[arg(long, value_enum, default_value_t = EncodingArg::Both)]
        encoding: EncodingArg,
        #[arg(long, default_value_t = 100)]
        max_hits: usize,
        #[arg(long)]
        json: bool,
    },
    /// Extract printable strings with image offsets.
    Strings {
        image: PathBuf,
        #[arg(long, default_value_t = 8)]
        min_chars: usize,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long, value_enum, default_value_t = EncodingArg::Both)]
        encoding: EncodingArg,
        #[arg(long)]
        json: bool,
    },
    /// Find bounded, structurally plausible file and executable candidates.
    Files {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export one validated file candidate without overwriting existing files.
    ExtractFile {
        image: PathBuf,
        /// File offset from `mae files` (decimal or 0x-prefixed hexadecimal).
        file_offset: String,
        destination: PathBuf,
        #[arg(long, default_value_t = 10_000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Identify Linux, Darwin, and Windows kernel banner records.
    Banners {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux kernel version banners without symbols.
    LinuxBanner {
        image: PathBuf,
        #[arg(long, default_value_t = 20)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Report physical-memory ranges from a LiME image.
    LinuxLimeInfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Recover profile-validated Linux kernel virtual and physical relocation shifts.
    LinuxAslrShift {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect the Linux IPv4 and IPv6 neighbor caches.
    LinuxArp {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux task_struct candidates using a locally matched DWARF profile.
    LinuxProcesses {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List verified Linux process threads with their process identities and credentials.
    #[command(name = "linux-threads")]
    LinuxThreads {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show verified active Linux processes using Volatility-style pslist fields.
    #[command(name = "linux-pslist")]
    LinuxPsList {
        image: PathBuf,
        #[arg(long = "pid", value_delimiter = ',')]
        pids: Vec<u32>,
        #[arg(long)]
        threads: bool,
        #[arg(long)]
        decorate_comm: bool,
        #[arg(long, requires = "output_directory")]
        dump: bool,
        #[arg(long)]
        output_directory: Option<PathBuf>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Linux task_struct objects from the legacy SLAB cache.
    #[command(name = "linux-pslist-cache")]
    LinuxPsListCache {
        image: PathBuf,
        #[arg(long = "pid", value_delimiter = ',')]
        pids: Vec<u32>,
        #[arg(short = 'u', long)]
        unallocated: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Linux task_struct candidates using Volatility-style psscan fields.
    #[command(name = "linux-psscan")]
    LinuxPsScan {
        image: PathBuf,
        #[arg(long = "pid", value_delimiter = ',')]
        pids: Vec<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List per-task Linux capability sets.
    LinuxCapabilities {
        image: PathBuf,
        #[arg(long = "pid", value_delimiter = ',')]
        pids: Vec<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Map captured Linux image strings back to process virtual addresses.
    LinuxStrings {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 8)]
        min_chars: usize,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long, value_enum, default_value_t = EncodingArg::Both)]
        encoding: EncodingArg,
        #[arg(long)]
        json: bool,
    },
    /// Recover the profile-described Linux kernel I/O resource tree.
    #[command(alias = "linux-iomem")]
    LinuxIoMem {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(
            long,
            help = "Omit the iomem_resource root row for Volatility 2-style output"
        )]
        volatility2: bool,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux network interfaces and their IPv4/IPv6 addresses.
    LinuxNetworkInterfaces {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover the Linux boot timestamp from the exact-release timekeeper.
    LinuxBoottime {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux kernel-thread candidates and kthread handler addresses.
    LinuxKthreads {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate bounded core, loaded-module, ftrace, and BPF Linux kallsyms symbols.
    LinuxKallsyms {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        core: bool,
        #[arg(long)]
        modules: bool,
        #[arg(long)]
        ftrace: bool,
        #[arg(long)]
        bpf: bool,
        #[arg(long)]
        json: bool,
    },
    /// Find and parse Linux VMCOREINFO ELF notes in the image bytes.
    LinuxVmcoreinfo {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_entries: usize,
        #[arg(long)]
        json: bool,
    },
    /// List mapped ELF images found in Linux process address spaces.
    LinuxElfs {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, value_name = "DIR")]
        dump_directory: Option<PathBuf>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan mapped memory bytes using a Rust byte regular expression.
    RegexScan {
        image: PathBuf,
        pattern: String,
        #[arg(long, default_value_t = 128)]
        max_size: usize,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find patch rules that match and show read-only replacement previews.
    #[command(name = "patcher")]
    Patcher {
        image: PathBuf,
        patch_file: PathBuf,
        #[arg(long, default_value_t = mae::patcher::DEFAULT_MAX_PAGES)]
        max_pages: u64,
        #[arg(long)]
        json: bool,
    },
    /// Scan mapped memory-image chunks with a YARA rule file.
    YaraScan {
        image: PathBuf,
        rule_file: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long, default_value_t = 1024 * 1024)]
        overlap: usize,
        #[arg(long, default_value_t = 30000)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Show Linux process candidates in a parent/child tree.
    LinuxPstree {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long, value_delimiter = ',')]
        pid: Vec<u32>,
        #[arg(long)]
        threads: bool,
        #[arg(long)]
        decorate_comm: bool,
        #[arg(long)]
        json: bool,
    },
    /// Recover macOS process records from the symbol-validated kernel allproc list.
    MacosProcesses {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List macOS kernel modules through the profile-described kmod_info list.
    MacosLsmod {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List kernel extensions through XNU's loaded-kext OSArray.
    MacosLsmodIokit {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect registered IOKit service notification callbacks.
    MacosNotifiers {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List mapped kext regions from XNU's dedicated kernel-extension VM map.
    MacosGkextmap {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate macOS IPv4 and IPv6 filter callbacks.
    MacosIpFilters {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate registered IOKit interest handlers.
    MacosInterestHandlers {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate loaded kernel C++ classes and their metaclass vtables.
    MacosKernelClasses {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export loaded macOS kernel extensions from their in-memory address ranges.
    #[command(aliases = ["mac-moddump", "mac_moddump"])]
    MacosModdump {
        image: PathBuf,
        #[arg(long)]
        regex: Option<String>,
        #[arg(long)]
        ignore_case: bool,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 16)]
        max_results: usize,
        #[arg(long, default_value_t = 268435456)]
        max_bytes: u64,
        #[arg(long)]
        json: bool,
    },
    /// Export readable virtual-memory pages from macOS processes.
    #[command(aliases = ["mac-memdump", "mac_memdump"])]
    MacosMemdump {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 16)]
        max_processes: usize,
        #[arg(long, default_value_t = 536870912)]
        max_bytes_per_process: u64,
        #[arg(long)]
        json: bool,
    },
    /// Inspect macOS devfs device nodes and cdevsw callback handlers.
    #[command(aliases = ["mac-devfs", "mac_devfs"])]
    MacosDevfs {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export dyld-reported Mach-O images from macOS processes.
    #[command(aliases = ["mac-librarydump", "mac_librarydump"])]
    MacosLibrarydump {
        image: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(
            long,
            value_name = "ADDRESS",
            help = "Optional decimal or 0x-prefixed image base"
        )]
        base: Option<String>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export the main Mach-O image from selected macOS processes.
    #[command(aliases = ["mac-procdump", "mac_procdump"])]
    MacosProcdump {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 16)]
        max_processes: usize,
        #[arg(long)]
        json: bool,
    },
    /// List active macOS mounts through the profile-described mountlist.
    MacosMounts {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List profile-described macOS sysctl OIDs and handler addresses.
    MacosSysctl {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List macOS kauth scopes and their embedded active listeners.
    MacosKauth {
        image: PathBuf,
        #[arg(long, default_value_t = 4096)]
        max_scopes: usize,
        #[arg(long, default_value_t = 10000)]
        max_listeners: usize,
        #[arg(long)]
        json: bool,
    },
    /// List event filters registered by macOS processes.
    MacosKevents {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List threads linked from active macOS process tasks.
    MacosThreads {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List macOS processes linked through the global kernel task queue.
    MacosTasks {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Cross-check macOS processes found through allproc and the global task queue.
    MacosPsxview {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Walk the macOS PID hash table.
    MacosPidHash {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Walk the macOS process-group hash table.
    MacosPgrpHash {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Walk the macOS session hash table and report session leaders.
    MacosSessions {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Classify active macOS thread continuations against kernel, kext, and process mappings.
    MacosOrphanThreads {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List active macOS process file descriptors and recover vnode paths.
    MacosLsof {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate files reachable from active macOS mount vnode lists.
    MacosListFiles {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List macOS allocator zones and their active/free counts.
    #[command(aliases = ["mac-list-zones", "mac_list_zones"])]
    MacosListZones {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover candidate terminated macOS process records from the freed proc zone.
    #[command(aliases = ["mac-dead-procs", "mac_dead_procs"])]
    MacosDeadProcs {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover candidate freed vnode records from the macOS vnodes zone.
    #[command(aliases = ["mac-dead-vnodes", "mac_dead_vnodes"])]
    MacosDeadVnodes {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover candidate terminated socket records from the macOS socket zone.
    #[command(aliases = ["mac-dead-sockets", "mac_dead_sockets"])]
    MacosDeadSockets {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check macOS syscall and Mach trap handler tables.
    MacosKernelTables {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect XNU syscall and Mach trap entrypoints for early direct redirects.
    MacosKernelApiHooks {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find syscall dispatch instructions that reference shadow syscall tables.
    MacosCheckSyscallShadow {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate macOS VFS and vnode file-operation handlers.
    MacosCheckFop {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Mach Interface Generator (MIG) routine handlers.
    MacosCheckMigTable {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List callbacks registered by macOS kernel socket filters.
    MacosSocketFilters {
        image: PathBuf,
        #[arg(long, default_value_t = 4096)]
        max_filters: usize,
        #[arg(long, default_value_t = 10000)]
        max_handlers: usize,
        #[arg(long)]
        json: bool,
    },
    /// List loaded macOS TrustedBSD policies and their non-null callbacks.
    MacosTrustedbsd {
        image: PathBuf,
        #[arg(long, default_value_t = 4096)]
        max_policies: usize,
        #[arg(long, default_value_t = 10000)]
        max_handlers: usize,
        #[arg(long)]
        json: bool,
    },
    /// List timers queued on active macOS CPU clock queues.
    MacosTimers {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List processes subscribed to macOS VFS events.
    #[command(alias = "macos-vfsevents")]
    MacosVfsEvents {
        image: PathBuf,
        #[arg(long, default_value_t = 256)]
        max_watchers: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show macOS processes in a parent/child tree.
    MacosPstree {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover process argument strings through macOS user page tables.
    MacosProcessArguments {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover timestamped Bash command history from macOS shell process memory.
    MacosBash {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover command-to-path hash tables from macOS Bash process memory.
    #[command(aliases = ["mac-bash-hash", "mac_bash_hash"])]
    MacosBashHash {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long)]
        scan_all_processes: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Darwin kernel version banner strings.
    MacosVersion {
        image: PathBuf,
        #[arg(long, default_value_t = 20)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Identify the exact matching macOS kernel profile and KASLR slide.
    #[command(aliases = ["mac-get-profile", "mac_get_profile", "mac-find-aslr-shift", "mac_find_aslr_shift", "macos_get_profile", "macos_find_aslr_shift"])]
    MacosProfile {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Read macOS kernel version, RAM, and CPU counts from the matched ISF.
    MacosMachineInfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Read the macOS kernel boot command line from the matched ISF.
    #[command(aliases = ["mac-print-boot-cmdline", "mac_print_boot_cmdline"])]
    MacosBootArgs {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Recover accepted local Calendar event records from captured macOS memory.
    MacosCalendar {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Contacts.app entries from writable private SQLite mappings.
    #[command(aliases = ["mac-contacts", "mac_contacts"])]
    MacosContacts {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover resident compressed and raw pages from the macOS memory compressor.
    #[command(aliases = ["mac-compressed-swap", "mac_compressed_swap"])]
    MacosCompressedSwap {
        image: PathBuf,
        #[arg(long, required = true)]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_pages: usize,
        #[arg(long, default_value_t = 268435456)]
        max_output_bytes: u64,
        #[arg(long)]
        json: bool,
    },
    /// Recover candidate keychain key buffers from securityd mappings.
    #[command(aliases = ["mac-keychaindump", "mac_keychaindump"])]
    MacosKeychain {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export bounded HTML notes from writable private Notes process mappings.
    #[command(aliases = ["mac-notesapp", "mac_notesapp"])]
    MacosNotes {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long = "output-dir")]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export bounded Adium message fragments from process memory.
    #[command(aliases = ["mac-adium", "mac_adium"])]
    MacosAdium {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long = "output-dir")]
        output_directory: PathBuf,
        #[arg(long)]
        wide: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover initial process environment strings through macOS user page tables.
    #[command(aliases = ["mac-bash-env", "mac_bash_env", "macos_bash_env"])]
    MacosProcessEnvironment {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate process virtual-memory maps using the matching macOS ISF.
    MacosMemoryRegions {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export one selected macOS process vm_map region.
    MacosDumpMap {
        image: PathBuf,
        #[arg(long, required = true)]
        pid: i32,
        #[arg(long, required = true)]
        map_start: String,
        #[arg(long, required = true)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Export resident cached pages for a vnode returned by macos-list-files.
    #[command(aliases = ["mac-dump-file", "mac_dump_file"])]
    MacosDumpFile {
        image: PathBuf,
        #[arg(long, required = true)]
        vnode_address: String,
        #[arg(long, required = true)]
        output: PathBuf,
        #[arg(long, default_value_t = 1073741824)]
        max_bytes: u64,
        #[arg(long)]
        json: bool,
    },
    /// Recover resident cached files from active macOS vnode lists.
    #[command(aliases = ["mac-recover-filesystem", "mac_recover_filesystem"])]
    MacosRecoverFilesystem {
        image: PathBuf,
        #[arg(long, required = true)]
        output_dir: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_files: usize,
        #[arg(long, default_value_t = 268435456)]
        max_file_bytes: u64,
        #[arg(long, default_value_t = 1073741824)]
        max_total_bytes: u64,
        #[arg(long)]
        json: bool,
    },
    /// Extract physical-image strings and attribute captured pages to macOS processes.
    MacosStrings {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 8)]
        min_chars: usize,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long, value_enum, default_value_t = EncodingArg::Both)]
        encoding: EncodingArg,
        #[arg(long)]
        json: bool,
    },
    /// Find executable macOS process mappings and read process-memory samples.
    MacosMalfind {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long, value_name = "DIR")]
        dump_directory: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Recover loader-reported macOS images from dyld process metadata.
    MacosDyldMaps {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find macOS imported API pointers or entrypoints redirected outside their expected images.
    #[command(alias = "macos-apihooks")]
    MacosApiHooks {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare macOS Mach-O mappings with dyld's loaded image list.
    #[command(alias = "macos-ldrmodules")]
    MacosLdrModules {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover macOS TCP, UDP, raw-IP, and UNIX sockets with process owners.
    MacosNetwork {
        image: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Match macOS raw sockets to processes and file descriptors.
    MacosListRaw {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Walk macOS ARP neighbor records.
    MacosArp {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Walk the macOS IPv4 route radix tree.
    MacosRoutes {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover the XNU kernel message buffer using the matching macOS ISF.
    MacosDmesg {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover macOS network interfaces and their addresses from XNU kernel structures.
    MacosIfconfig {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux process arguments and environment strings through user page tables.
    LinuxProcessMemory {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux process IDs, parent IDs, comm values, and recovered arguments.
    #[command(name = "linux-psaux")]
    LinuxPsAux {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare executable function bytes in Linux process memory with a known-good ELF.
    LinuxProcessHollow {
        image: PathBuf,
        /// Decimal or 0x-prefixed VMA base address.
        #[arg(long)]
        base: String,
        /// Known-good executable or shared-library ELF file.
        #[arg(long)]
        known_good: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux process environment entries under the Volatility 2 dynamic-env plugin name.
    LinuxDynamicEnv {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux environment variables in Volatility 3 Envars row format.
    LinuxEnvars {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux process environment entries under the Volatility 2 Bash-env plugin name.
    LinuxBashEnv {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux process environment strings in Volatility 2 PsEnv format.
    #[command(name = "linux-psenv")]
    LinuxPsEnv {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare Linux executable paths, argv[0], and comm for spoofing leads.
    LinuxProcessSpoofing {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux Bash command history from validated process heap records.
    LinuxBashHistory {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Bash command-to-executable hash-table entries.
    LinuxBashHash {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover the Linux kernel printk buffer using exact-release symbols.
    LinuxDmesg {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Summarize legacy Linux SLAB caches from profile-described kernel lists.
    #[command(alias = "linux-slabinfo")]
    LinuxSlabInfo {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Linux mounts from SLAB caches and active namespace trees.
    #[command(alias = "linux-mount")]
    LinuxMountCache {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        /// Include objects marked free by legacy SLAB metadata.
        #[arg(long)]
        unallocated: bool,
        #[arg(long)]
        json: bool,
    },
    /// List recovered Linux tmpfs mounts or archive one selected mount's files.
    LinuxTmpfs {
        image: PathBuf,
        #[arg(long)]
        destination: Option<PathBuf>,
        /// One-based tmpfs index shown by listing output.
        #[arg(long)]
        superblock: Option<usize>,
        #[arg(long, default_value_t = 1000)]
        max_files: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan truecrypt process heaps for cached passphrase structures.
    LinuxTruecryptPassphrase {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux dentry-cache objects and partial paths.
    LinuxDentryCache {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        /// Include objects marked free by the legacy SLAB metadata.
        #[arg(long)]
        unallocated: bool,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate VMA objects in the Linux vm_area_struct SLAB cache.
    LinuxVmaCache {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        /// Include objects marked free by the legacy SLAB metadata.
        #[arg(long)]
        unallocated: bool,
        #[arg(long)]
        json: bool,
    },
    /// Recover packet buffers from the Linux sk_buff SLAB caches.
    LinuxSkBuffCache {
        image: PathBuf,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        /// Include objects marked free by the legacy SLAB metadata.
        #[arg(long)]
        unallocated: bool,
        #[arg(long)]
        json: bool,
    },
    /// Export packets waiting in process-visible Linux socket queues.
    #[command(alias = "linux-pkt-queues")]
    LinuxPacketQueues {
        image: PathBuf,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Read a bounded virtual-address range from a selected process.
    ReadProcessMemory {
        image: PathBuf,
        #[arg(long)]
        pid: u64,
        /// Decimal or 0x-prefixed hexadecimal process virtual address.
        #[arg(long)]
        address: String,
        #[arg(long, default_value_t = 256)]
        length: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux process virtual-memory regions from VMA lists or x86_64 maple trees.
    LinuxMemoryRegions {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux VMAs in the Volatility 3 proc.Maps field format.
    LinuxMaps {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        /// Include only VMAs containing one or more supplied virtual addresses.
        #[arg(long = "address")]
        addresses: Vec<String>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux process maps by forcing the legacy VMA linked list.
    #[command(name = "linux-proc-maps")]
    LinuxProcMaps {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux process maps by forcing the profile-described VMA red-black tree.
    #[command(name = "linux-proc-maps-rb")]
    LinuxProcMapsRb {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Rebuild loaded ELF images from process address spaces.
    #[command(alias = "linux-librarydump")]
    LinuxLibraryDump {
        image: PathBuf,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Dump each selected Linux process's main executable ELF image.
    #[command(alias = "linux-procdump")]
    LinuxProcDump {
        image: PathBuf,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List process descriptors that own kernel packet sockets.
    LinuxListRaw {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Dump a Linux process VMA, zero-filling unavailable pages.
    LinuxDumpMap {
        image: PathBuf,
        #[arg(long)]
        pid: u32,
        /// Decimal or 0x-prefixed hexadecimal VMA start address.
        #[arg(long)]
        start: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Dump all recovered Linux process VMAs as separate files.
    LinuxDumpMaps {
        image: PathBuf,
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Resolve Linux process VMA pages to physical addresses.
    LinuxMemmap {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Linux process VMAs with a Rust byte regular expression.
    LinuxVmaRegexScan {
        image: PathBuf,
        pattern: String,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 128)]
        max_size: usize,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Linux process VMAs with YARA-X rules.
    LinuxVmaYaraScan {
        image: PathBuf,
        rule_file: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long, default_value_t = 1024 * 1024)]
        overlap: usize,
        #[arg(long, default_value_t = 30000)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Recover loader-reported Linux libraries from ELF link maps.
    LinuxLibraryList {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Linux ELF PLT relocations for GOT targets outside executable mappings.
    #[command(alias = "linux-plthook")]
    LinuxPltHook {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Detect Linux user-mode API entry redirects reached through PLT slots.
    LinuxApiHooks {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare Linux ELF mappings with the dynamic loader's link_map list.
    LinuxLdrModules {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect active Linux tasks for ptrace tracer and tracee relationships.
    LinuxPtrace {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate tasks through the initial PID namespace's XArray IDR.
    LinuxPidHashTable {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare Linux task candidates with active-list and PID-table views.
    #[command(name = "linux-psxview")]
    LinuxPsxView {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find active Linux tasks that share the same credential object.
    LinuxCheckCreds {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find suspicious Linux process mappings using Volatility malfind heuristics.
    LinuxMalfind {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long, value_name = "DIR")]
        dump_directory: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect the Linux IDT and resolve handler addresses against kernel symbols.
    LinuxCheckIdt {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Linux syscall tables and resolve handler addresses.
    LinuxCheckSyscall {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check the 32-bit ARM high-vector SWI entry and vector_swi code signature.
    LinuxCheckEvtArm {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check the 32-bit ARM sys_call_table against exact-profile kernel symbols.
    LinuxCheckSyscallArm {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Linux TTY line-discipline receive_buf callbacks.
    LinuxCheckTty {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Linux tracepoint probe callbacks.
    LinuxTracepoints {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect registered Linux ftrace operations and function filters.
    LinuxFtrace {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux perf events and attached BPF program metadata.
    LinuxPerfEvents {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Linux eBPF programs from the kernel prog_idr.
    LinuxEbpf {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Linux network protocol operation pointers.
    LinuxCheckAfinfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Check bounded Linux core-kernel function prologues for out-of-range redirects.
    LinuxCheckInlineKernel {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect referenced Linux file_operations handlers against kernel text and modules.
    LinuxCheckFops {
        image: PathBuf,
        /// Optional decimal or 0x-prefixed inode kernel address.
        #[arg(long)]
        inode: Option<String>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux module candidates missing from the active modules list.
    LinuxHiddenModules {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect the Linux keyboard notifier callback chain.
    LinuxKeyboardNotifiers {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux process file descriptors from profile-described fd tables.
    LinuxFiles {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List open files with inode metadata, optionally restricting to regular files.
    #[command(name = "linux-lsof")]
    LinuxLsof {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        files_only: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux process file references under the Volatility 2 kernel-opened-files plugin name.
    LinuxKernelOpenedFiles {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover current working directories from Linux fs_struct.pwd values.
    LinuxGetcwd {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover saved Linux x86_64 context-switch registers for each task.
    LinuxInfoRegs {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux framebuffer metadata and optionally dump raw buffers.
    LinuxFbdev {
        image: PathBuf,
        #[arg(long)]
        dump_directory: Option<PathBuf>,
        #[arg(long, default_value_t = 32)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Resolve Linux task kernel-stack values against available kallsyms sources.
    #[command(alias = "linux-pscallstack")]
    LinuxPsCallStack {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        unresolved: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover user-mode stack frames using frame pointers and bounded direct-call scanning.
    #[command(alias = "linux_process_stack")]
    LinuxProcessStack {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect the legacy Linux IPv4 route cache.
    LinuxRouteCache {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Report Linux processor vendor and model identifiers.
    LinuxCpuinfo {
        image: PathBuf,
        #[arg(long, default_value_t = 256)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List inode-backed files reachable from mounted Linux dentry trees.
    LinuxFindFiles {
        image: PathBuf,
        #[arg(long)]
        path: Option<String>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate resident Linux page-cache pages for a kernel inode address.
    LinuxPageCache {
        image: PathBuf,
        /// Inode kernel virtual address from a validated MAE result (decimal or 0x-prefixed hex).
        #[arg(long)]
        inode_address: String,
        #[arg(long, default_value_t = 4096)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct a sparse file from resident Linux page-cache pages.
    LinuxExportCachedFile {
        image: PathBuf,
        /// Inode kernel virtual address from a validated MAE result.
        #[arg(long)]
        inode_address: String,
        /// New output path; the file and its .mae.json manifest must not exist.
        #[arg(long)]
        destination: PathBuf,
        #[arg(long, default_value_t = 4096)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover mounted Linux regular files into a gzip-compressed tar archive.
    LinuxRecoverFs {
        image: PathBuf,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_files: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover profile-driven Linux kernel module candidates.
    LinuxModules {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare Linux module candidates across the memory scan, active list, and sysfs.
    LinuxModxview {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct a Linux module ELF, or export its raw core allocation.
    LinuxModuleExtract {
        image: PathBuf,
        /// Core base address from `mae linux-modules` (decimal or 0x-prefixed hex).
        #[arg(long)]
        core_base: String,
        #[arg(long)]
        destination: PathBuf,
        /// Output format: elf (default) or raw.
        #[arg(long, default_value = "elf")]
        format: String,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct a loaded Linux module as a bounded ELF64 section image.
    LinuxModdump {
        image: PathBuf,
        /// Core base address from `mae linux-modules` (decimal or 0x-prefixed hex).
        #[arg(long)]
        core_base: String,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Compare the active Linux modules list with sysfs module_kset.
    LinuxCheckModules {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate modern Linux IPv4/IPv6 netfilter hook registrations.
    LinuxNetfilter {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover profile-described IPv4/IPv6 TCP sockets and connections.
    LinuxTcp {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover profile-described Linux IPv4/IPv6 UDP sockets.
    LinuxUdp {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Linux TCP, UDP, and raw-IP socket candidates in one image pass (Volatility netscan).
    #[command(name = "linux-netscan")]
    LinuxNetscan {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Linux TCP, UDP, Unix-domain, and packet socket candidates together.
    #[command(name = "linux-netstat")]
    LinuxNetstat {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Linux memory for TCP, UDP, raw-IP, and Unix-domain sockets.
    #[command(name = "linux-sockscan")]
    LinuxSockScan {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List process-visible Linux sockets and attached classic/eBPF filter metadata.
    #[command(name = "linux-sockstat")]
    LinuxSockstat {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover profile-described Linux Unix domain socket candidates.
    LinuxUnixSockets {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan a supported Windows image for structurally plausible processes.
    Processes {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Windows processes verified through the active process list.
    #[command(name = "windows-pslist")]
    WindowsPsList {
        image: PathBuf,
        #[arg(long = "pid")]
        pids: Vec<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long)]
        physical: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find Windows processes through EPROCESS pool tags and structural checks.
    #[command(name = "windows-psscan")]
    WindowsPsScan {
        image: PathBuf,
        #[arg(long = "pid")]
        pids: Vec<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long)]
        physical: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare the physical Windows process candidate scan with ActiveProcessLinks.
    WindowsPsxview {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Count Windows mapped and nonpresent pages from the system page tables.
    WindowsStatistics {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Windows system virtual-address regions using a matching kernel PDB.
    WindowsVirtmap {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Search a loaded TrueCrypt kernel module for cached passphrase structures.
    WindowsTruecryptPassphrase {
        image: PathBuf,
        #[arg(long, default_value_t = 5, value_name = "1-64")]
        minimum_length: usize,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Extract product version fields from loaded Windows PE resource trees.
    WindowsVerinfo {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate main-executable import address tables in Windows processes.
    WindowsIat {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare process main-image IAT targets with loaded user-mode module ranges.
    #[command(alias = "apihooks")]
    WindowsApiHooks {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Disassemble executable main-image sections and locate indirect calls to imported APIs.
    #[command(alias = "impscan")]
    WindowsImpScan {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find validated direct SYSCALL invocation blocks in supported Windows processes.
    #[command(aliases = ["direct-system-calls", "direct_syscalls"])]
    WindowsDirectSystemCalls {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find indirect system-call stubs that jump into ntdll.dll or win32u.dll.
    #[command(aliases = ["indirect-system-calls", "indirect_syscalls"])]
    WindowsIndirectSystemCalls {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check ETW export entry points for RET or near-JMP patches.
    #[command(aliases = ["etwpatch", "windows-etwpatch"])]
    WindowsEtwPatch {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare selected ntdll syscall stubs across Windows processes.
    #[command(alias = "unhooked-system-calls")]
    WindowsUnhookedSystemCalls {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Resolve PE exports or kernel PDB symbols by name or address.
    WindowsPeSymbols {
        image: PathBuf,
        #[arg(long)]
        module: String,
        #[arg(long = "symbol", num_args = 1..)]
        symbols: Vec<String>,
        #[arg(long = "address", num_args = 1..)]
        addresses: Vec<String>,
        #[arg(long, default_value = "processes")]
        source: String,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check LSASS cryptdll RC4-HMAC function pointers for Skeleton Key indicators.
    #[command(alias = "skeleton-key-check")]
    WindowsSkeletonKeyCheck {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows memory for pool allocations with selected four-byte tags.
    WindowsPoolScan {
        image: PathBuf,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Run the available Windows pool-backed object scanners as one bounded scan set.
    #[command(name = "windows-multiscan", alias = "multiscan")]
    WindowsMultiScan {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results_per_scanner: usize,
        #[arg(long)]
        json: bool,
    },
    /// Convert a PDB-profiled Windows AMD64 physical-memory image into a DMP file.
    #[command(name = "windows-raw2dmp", alias = "raw2dmp")]
    WindowsRaw2Dmp {
        image: PathBuf,
        #[arg(long, required = true)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Find Windows 7 x64 _OBJECT_TYPE allocations using the matching kernel PDB.
    #[command(name = "windows-objtypescan", alias = "objtypescan")]
    WindowsObjTypeScan {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect bounded pool-tagged allocations and print a memory preview.
    #[command(name = "pool-peek", alias = "windows-pool-peek")]
    WindowsPoolPeek {
        image: PathBuf,
        #[arg(long)]
        tag: String,
        #[arg(long, default_value_t = 0)]
        min_size: usize,
        #[arg(long, default_value_t = 4096)]
        max_size: usize,
        #[arg(long)]
        paged: bool,
        #[arg(long, default_value_t = 128)]
        preview_bytes: usize,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Summarize the Windows kernel's pool tag tracking table.
    #[command(name = "windows-pool-tracker", alias = "pooltracker")]
    WindowsPoolTracker {
        image: PathBuf,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        show_free: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Decrypt local Windows SAM account password hashes when their registry hives are recoverable.
    WindowsHashdump {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect the PO_MEMORY_IMAGE header from a Windows hibernation file.
    #[command(name = "hibinfo")]
    WindowsHibInfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Recover legacy Windows XP event records mapped by services.exe.
    Evtlogs {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_records: usize,
        #[arg(long)]
        json: bool,
    },
    /// List HPAK container sections and report the PHYSDUMP section.
    Hpakinfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Extract the HPAK PHYSDUMP section into a raw memory image.
    Hpakextract {
        image: PathBuf,
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a VirtualBox ELF core dump and its memory ranges.
    Vboxinfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a QEMU ELF core dump and its memory ranges.
    Qemuinfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect VMware VMSS/VMSN metadata and snapshot memory runs.
    Vmwareinfo {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Decrypt named LSA secrets from the SECURITY hive.
    WindowsLsadump {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Decrypt cached domain logon verifiers from the SECURITY hive.
    WindowsCachedump {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show active Windows processes and Volatility-style fields in a parent/child tree.
    WindowsPstree {
        image: PathBuf,
        #[arg(long = "pid")]
        pids: Vec<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long)]
        physical: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Extract Windows process command lines through their PEBs and page tables.
    WindowsCommandLines {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Extract process environment variables through their PEBs and page tables.
    WindowsEnvars {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 10_000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Extract token privilege presence and enabled state for Windows processes.
    WindowsPrivileges {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10_000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Extract process primary-token SIDs and group attributes for Windows processes.
    WindowsSids {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10_000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover ROT13-decoded program execution history from Windows UserAssist keys.
    WindowsUserAssist {
        image: PathBuf,
        #[arg(long)]
        hive: Option<String>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Decode the active Windows AppCompatCache (Shimcache) execution trace.
    WindowsShimcache {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan the Windows ahcache memory AVL list for Shimcache records.
    #[command(name = "windows-shimcachemem")]
    WindowsShimcacheMem {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Windows Shellbag folder-navigation records.
    WindowsShellbags {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover Internet Explorer URL records, with optional LEAK and REDR records.
    WindowsIehistory {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        /// Include deleted URL cache records (Volatility 2 LEAK records).
        #[arg(long)]
        include_deleted: bool,
        /// Include redirected URL cache records (Volatility 2 REDR records).
        #[arg(long)]
        include_redirected: bool,
        #[arg(long)]
        json: bool,
    },
    /// Recover console command-history buffers from supported Windows processes.
    WindowsCmdscan {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover supported Windows console titles, histories, and screen buffers.
    WindowsConsoles {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate user-mode modules from supported Windows process loader lists.
    WindowsModules {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Report Windows kernel, symbol, KDBG, KPCR, and shared-user-data metadata.
    WindowsInfo {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Dump loader-listed Windows DLLs from supported AMD64 process memory.
    #[command(name = "dlldump")]
    WindowsDllDump {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        /// Decimal or 0x-prefixed hexadecimal module base.
        #[arg(long)]
        base: Option<String>,
        #[arg(short = 'r', long)]
        regex: Option<String>,
        #[arg(short = 'i', long)]
        ignore_case: bool,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan memory for DER-encoded X.509 certificates and PKCS private keys.
    #[command(name = "dumpcerts")]
    WindowsDumpCerts {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        /// Scan physical image bytes instead of process VADs.
        #[arg(long)]
        physical: bool,
        #[arg(long)]
        output_directory: Option<PathBuf>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate linked kernel drivers using a matching PDB or supported fixed layout.
    WindowsKernelModules {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan MmLd pool allocations for Windows kernel module candidates.
    #[command(name = "windows-modscan")]
    WindowsModscan {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan AMD64 KDBG candidates or recover XP x86 KDBG through the KPCR chain.
    #[command(alias = "windows-kdbgscan")]
    WindowsKdbgScan {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Display XP x86 interrupt and global descriptor tables.
    WindowsIdtGdt {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Export a loaded AMD64 Windows kernel module's virtual image.
    WindowsKernelModuleDump {
        image: PathBuf,
        /// Decimal or 0x-prefixed hexadecimal module base from windows-kernel-modules.
        #[arg(long)]
        base: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct an in-memory PE at a base address in selected processes.
    #[command(alias = "windows-pedump")]
    WindowsPeDump {
        image: PathBuf,
        /// Decimal or 0x-prefixed hexadecimal user-mode PE base.
        #[arg(long)]
        base: String,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct executable images from supported AMD64 Windows processes.
    Procdump {
        image: PathBuf,
        output_directory: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover text-bearing extra heap allocations from Windows XP Notepad.
    Notepad {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_candidates: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare EPROCESS, audit, and PEB image-name and path evidence.
    WindowsPebMasquerade {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check process image bases and VAD protections for hollowing indicators.
    WindowsHollowProcesses {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check active processes for image file objects marked for deletion.
    #[command(alias = "windows-processghosting")]
    WindowsProcessGhosting {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan protected Windows kernel pools for Driver object candidates.
    WindowsDriverObjects {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Build a bounded tree of recovered Windows drivers and device stacks.
    WindowsDeviceTree {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect Windows driver IRP major-function dispatch routines.
    WindowsDriverIrp {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Associate Windows Driver object candidates with loaded kernel modules.
    WindowsDriverModule {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate process handles using a matching PDB or supported fixed layout.
    WindowsHandles {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 10_000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan protected Windows kernel pools for FILE_OBJECT candidates.
    WindowsFiles {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Carve NTFS MFT records and resident filename/timestamp metadata.
    WindowsMftscan {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(
            long,
            help = "Include full resident $DATA values as Base64, capped at 16 MiB total"
        )]
        include_resident_data: bool,
        #[arg(long)]
        json: bool,
    },
    /// Build a time-ordered timeline from supported Windows, Linux, or macOS sources.
    Timeliner {
        image: PathBuf,
        #[arg(long, default_value_t = 100_000)]
        max_events: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover threads from PDB-derived process lists or supported kernel pools.
    WindowsThreads {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List suspended non-terminated threads using matching AMD64 PDB layouts.
    WindowsSuspendedThreads {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find pool-scanned kernel threads whose starts do not map to loaded modules.
    WindowsOrphanKernelThreads {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Report debug registers mapped into file-backed process VADs.
    #[command(alias = "windows-debugregisters")]
    WindowsDebugRegisters {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Flag thread start addresses in non-file-backed or unexpected-protection VADs.
    WindowsSuspiciousThreads {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan protected Windows kernel pools for mutant/mutex objects.
    WindowsMutants {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows kernel pools for registry hive candidates.
    WindowsRegistryHives {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List registry hives reached through the active Windows HiveList.
    #[command(name = "windows-hivelist")]
    WindowsHiveList {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows pool allocations for registry hive candidates.
    #[command(name = "windows-hivescan")]
    WindowsHiveScan {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export recovered registry hives into a new directory.
    WindowsDumpRegistry {
        image: PathBuf,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long)]
        hive_name: Option<String>,
        #[arg(long, default_value_t = 1000)]
        max_hives: usize,
        #[arg(long)]
        json: bool,
    },
    /// Report registry hives whose GetCellRoutine handler is outside the Windows kernel.
    #[command(alias = "windows-getcellroutine")]
    WindowsGetCellRoutine {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Read a registry key, values, and optionally a bounded subtree from supported Windows hives.
    WindowsRegistry {
        image: PathBuf,
        #[arg(long)]
        hive: Option<String>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long, default_value_t = 0)]
        max_depth: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover certificate-store entries from SYSTEM and SOFTWARE hives.
    WindowsCertificates {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        output_directory: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Recover execution and installation evidence from the Amcache registry hive.
    WindowsAmcache {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover scheduled task paths and linked TaskCache registry records.
    WindowsScheduledTasks {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List processes with recovered Windows session and environment context.
    WindowsSessions {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows 7 x64 GUI pool allocations for named window stations.
    #[command(name = "windows-windowstations")]
    WindowsWindowStations {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Read Windows 7 x64 USER handle type information from the matched win32k image.
    #[command(name = "windows-gahti")]
    WindowsGahti {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Windows 7 x64 USER handles from the session-zero GUI table.
    #[command(name = "windows-userhandles", alias = "windows-user-handles")]
    WindowsUserHandles {
        image: PathBuf,
        #[arg(long = "type")]
        handle_type: Option<String>,
        #[arg(long)]
        include_free: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover clipboard formats and bounded clipboard data from Windows 7 x64 GUI state.
    #[command(name = "windows-clipboard")]
    WindowsClipboard {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Windows 7 x64 GDI timer objects and callback addresses.
    #[command(name = "windows-gditimers")]
    WindowsGdiTimers {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Windows 7 x64 WinEvent hooks and their target ranges.
    #[command(name = "windows-eventhooks")]
    WindowsEventHooks {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Traverse Windows 7 x64 desktop and thread message hook chains.
    #[command(name = "windows-messagehooks", alias = "windows-message-hooks")]
    WindowsMessageHooks {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover text and metadata from Windows 7 x64 Edit and ListBox controls.
    #[command(name = "windows-editbox")]
    WindowsEditbox {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Traverse Windows 7 x64 window stations, desktops, and owning processes.
    #[command(name = "windows-desktops")]
    WindowsDesktops {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows 7 x64 Desk-tagged pool allocations for desktop objects.
    #[command(name = "windows-deskscan")]
    WindowsDeskScan {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Windows 7 x64 GUI windows and their owning processes.
    #[command(name = "windows-windows")]
    WindowsWindows {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Write bounded labeled PNG pseudo-screenshots for recovered Windows desktops.
    #[command(name = "windows-screenshot")]
    WindowsScreenshot {
        image: PathBuf,
        #[arg(long, value_name = "DIR")]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 4096)]
        max_desktops: usize,
        #[arg(long)]
        json: bool,
    },
    /// Print Windows GUI windows with parent/child indentation.
    #[command(name = "windows-wintree", alias = "wintree")]
    WindowsWinTree {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Summarize recovered Windows GUI stations and desktops by session ID.
    #[command(name = "windows-gui-sessions")]
    WindowsGuiSessions {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows XP pool allocations for TCPA socket address objects.
    Sockscan {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate Windows jobs and their linked EPROCESS members.
    WindowsJoblinks {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List supported Windows kernel notification and bugcheck callbacks.
    #[command(alias = "callbacks")]
    WindowsCallbacks {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Service Control Manager memory for service records.
    WindowsServices {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Derive NT SERVICE SIDs from service names in the active SYSTEM control set.
    WindowsServiceSids {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare in-memory Windows services with active SYSTEM registry configuration.
    #[command(alias = "servicediff")]
    WindowsSvcDiff {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Correlate processes, services, drivers, file objects, and passphrases for TrueCrypt indicators.
    #[command(name = "truecrypt-summary")]
    WindowsTruecryptSummary {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover TrueCrypt 7.0a/7.1a AMD64 master keys from disk-device extensions.
    #[command(name = "truecryptmaster")]
    WindowsTruecryptMaster {
        image: PathBuf,
        #[arg(long, default_value = "7.1a")]
        version: String,
        #[arg(long)]
        output_directory: Option<PathBuf>,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Decode configured Windows audit categories from the SECURITY hive.
    WindowsAuditpol {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Read the active SYSTEM control set's Windows shutdown timestamp.
    WindowsShutdownTime {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows 7 kernel pools for string atom tables.
    #[command(aliases = ["atomscan", "atoms"])]
    WindowsAtoms {
        image: PathBuf,
        #[arg(long, default_value_t = 10_000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate big-page pool allocations using the matching kernel PDB.
    WindowsBigPools {
        image: PathBuf,
        #[arg(short = 't', long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long)]
        include_free: bool,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Volatility 2 compatible bigpagepools name; includes allocated and freed entries.
    #[command(name = "bigpagepools")]
    BigPagePools {
        image: PathBuf,
        #[arg(short = 't', long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Recover queued BIOS keyboard ring-buffer events from physical memory.
    #[command(alias = "windows-bioskbd")]
    WindowsBiosKbd {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Read the Windows Object Manager header cookie from a matching kernel PDB.
    WindowsObHeaderCookie {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Scan captured memory for potential MBRs and partition tables.
    WindowsMbrScan {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_candidates: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find Windows CodeView PDB identities and optionally verify a local PDB.
    WindowsSymbols {
        image: PathBuf,
        #[arg(long, value_name = "PDB")]
        pdb: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List process virtual memory regions from supported Windows VAD trees.
    WindowsMemoryRegions {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        /// Optional decimal or 0x-prefixed virtual address; return only its containing VAD.
        #[arg(long)]
        address: Option<String>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Walk process VAD trees and return node relationships and ranges.
    #[command(name = "windows-vad-walk")]
    WindowsVadWalk {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Map Windows process address spaces to physical and image-file offsets.
    WindowsMemmap {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 100000)]
        max_results: usize,
        /// Existing directory in which to write per-process packed memory dumps.
        #[arg(long, value_name = "DIR")]
        dump_directory: Option<PathBuf>,
        #[arg(long, default_value_t = 2147483648)]
        max_dump_bytes_per_process: u64,
        #[arg(long)]
        json: bool,
    },
    /// Extract image strings and attribute captured pages to Windows processes.
    WindowsStrings {
        image: PathBuf,
        #[arg(long, value_name = "FILE")]
        strings_file: Option<PathBuf>,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 8)]
        min_chars: usize,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long, value_enum, default_value_t = EncodingArg::Both)]
        encoding: EncodingArg,
        #[arg(long)]
        json: bool,
    },
    /// Export one Windows VAD by PID and virtual start address.
    WindowsVadDump {
        image: PathBuf,
        #[arg(long)]
        pid: u64,
        /// Decimal or 0x-prefixed hexadecimal VAD start address.
        #[arg(long)]
        start: String,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 1024 * 1024 * 1024)]
        max_vad_size: u64,
        #[arg(long)]
        json: bool,
    },
    /// Export committed file-backed Windows process mappings from memory.
    #[command(alias = "windows-dumpfiles")]
    WindowsDumpFiles {
        image: PathBuf,
        #[arg(long)]
        output_directory: PathBuf,
        #[arg(long, default_value_t = 256)]
        max_vads: usize,
        #[arg(long, default_value_t = 1024 * 1024 * 1024)]
        max_vad_size: u64,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows process VADs with a Rust byte regular expression.
    WindowsVadRegexScan {
        image: PathBuf,
        pattern: String,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        max_region_bytes: usize,
        #[arg(long, default_value_t = 128)]
        context_limit: usize,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows process VADs with YARA-X rules.
    WindowsVadYaraScan {
        image: PathBuf,
        rule_file: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long, default_value_t = 1024 * 1024)]
        overlap: usize,
        #[arg(long, default_value_t = 30000)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate the native Windows AMD64 system service table.
    WindowsSsdt {
        image: PathBuf,
        #[arg(long, default_value_t = 4096)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List historical unloaded Windows kernel modules from MmUnloadedDrivers.
    WindowsUnloadedModules {
        image: PathBuf,
        #[arg(long, default_value_t = 1024)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List Windows AMD64 KPCR and PRCB addresses from KiProcessorBlock.
    WindowsKpcrs {
        image: PathBuf,
        #[arg(long, default_value_t = 256)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Enumerate AMD64 per-CPU Windows kernel timers.
    #[command(alias = "timers")]
    WindowsTimers {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan supported Windows pools for validated symbolic-link objects.
    #[command(aliases = ["windows-symlinkscan", "windows_symlinkscan"])]
    WindowsSymlinkScan {
        image: PathBuf,
        #[arg(long, default_value_t = 10000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows process VADs for writable-executable and dirty executable-page candidates.
    WindowsMalfind {
        image: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_results: usize,
        #[arg(long, value_name = "DIR")]
        dump_directory: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Scan supported Windows kernel pools for TCP and UDP endpoint objects.
    WindowsNetwork {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List active Windows XP TCP connections through the live tcpip.sys table.
    #[command(alias = "connections")]
    WindowsConnections {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scan Windows XP memory for legacy TCPT TCP connection pool records.
    #[command(alias = "connscan")]
    WindowsConnscan {
        image: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Volatility-compatible pool scan name for Windows TCP/UDP endpoints.
    WindowsNetscan {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// Volatility-compatible active network table scan name.
    WindowsNetstat {
        image: PathBuf,
        #[arg(long)]
        pid: Option<u64>,
        #[arg(long, default_value_t = 5000)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List available and planned extractors.
    Plugins {
        #[arg(long)]
        json: bool,
    },
    /// Run the local MCP server for Codex over stdio.
    Mcp,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EncodingArg {
    Ascii,
    Utf16le,
    Both,
}

impl EncodingArg {
    fn search_encodings(self) -> Vec<SearchEncoding> {
        match self {
            Self::Ascii => vec![SearchEncoding::Ascii],
            Self::Utf16le => vec![SearchEncoding::Utf16Le],
            Self::Both => vec![SearchEncoding::Ascii, SearchEncoding::Utf16Le],
        }
    }

    fn string_flags(self) -> (bool, bool) {
        match self {
            Self::Ascii => (true, false),
            Self::Utf16le => (false, true),
            Self::Both => (true, true),
        }
    }
}

fn main() -> Result<()> {
    let worker = std::thread::Builder::new()
        .name("mae-cli".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run_cli)?;
    match worker.join() {
        Ok(result) => result,
        Err(_) => anyhow::bail!("MAE CLI worker thread panicked"),
    }
}

fn run_cli() -> Result<()> {
    match Cli::parse().command {
        Command::IsfInfo { profile, json } => {
            let report = inspect_isf(&profile)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("ISF:           {}", report.source);
                println!(
                    "Format:        {}",
                    report
                        .format_version
                        .as_ref()
                        .and_then(|value| value.as_str())
                        .unwrap_or("unknown")
                );
                let producer_name = report
                    .producer
                    .as_ref()
                    .and_then(|value| value.get("name"))
                    .and_then(|value| value.as_str())
                    .unwrap_or("unknown");
                let producer_version = report
                    .producer
                    .as_ref()
                    .and_then(|value| value.get("version"))
                    .and_then(|value| value.as_str());
                println!(
                    "Producer:      {}{}",
                    producer_name,
                    producer_version.map_or_else(String::new, |version| format!(" {version}"))
                );
                println!(
                    "OS metadata:   {}",
                    if report.os_metadata.is_empty() {
                        "unspecified".into()
                    } else {
                        report.os_metadata.join(", ")
                    }
                );
                println!("Symbols:       {}", report.symbol_count);
                println!("User types:    {}", report.type_count);
                println!("Base types:    {}", report.base_type_count);
                println!("Enums:         {}", report.enum_count);
                println!("Uncompressed:  {} bytes", report.uncompressed_size);
                for limitation in report.limitations {
                    println!("Limitation:    {limitation}");
                }
            }
        }
        Command::Inspect { image, json } => {
            let info = inspect_image(image)?;
            if json {
                emit(&info, true)?;
            } else {
                println!("Image:       {}", info.path.display());
                println!("Size:        {} bytes", info.size_bytes);
                println!("Format:      {:?}", info.format);
                println!("Read only:   {}", info.read_only);
                for evidence in info.format_evidence {
                    println!("Evidence:    {evidence}");
                }
                if let Some(dump) = info.windows_crash_dump {
                    println!("Signature:   {}", dump.signature);
                    println!("Dump arch:   {} ({})", dump.architecture, dump.machine_type);
                    println!("Windows:     {}.{}", dump.major_version, dump.minor_version);
                    println!("Dump type:   0x{:x}", dump.dump_type);
                    println!("Processors:  {}", dump.number_processors);
                    println!("Bugcheck:    0x{:08x}", dump.bugcheck_code);
                    println!("Parameters:  {:016x?}", dump.bugcheck_parameters);
                    println!("DTB:         0x{:x}", dump.directory_table_base);
                    println!("KDBG:        0x{:x}", dump.debugger_data_block);
                    println!("PFN DB:      0x{:x}", dump.pfn_database);
                    println!("Loaded mods: 0x{:x}", dump.loaded_module_list);
                    println!("Active procs:0x{:x}", dump.active_process_head);
                    println!(
                        "Physical:    {} pages in {} runs",
                        dump.physical_pages, dump.physical_runs
                    );
                    println!("Uptime:      {} x 100 ns", dump.system_uptime_100ns);
                    println!("             {}", dump.system_uptime);
                    println!("System time: FILETIME {}", dump.system_time_filetime);
                    if let Some(system_time) = dump.system_time_utc {
                        println!("             {system_time}");
                    }
                    println!("Comment:     {}", dump.comment);
                    if let (Some(header), Some(bitmap), Some(pages)) =
                        (dump.bitmap_header_size, dump.bitmap_size, dump.bitmap_pages)
                    {
                        println!(
                            "Bitmap:      header=0x{header:x} size=0x{bitmap:x} pages=0x{pages:x}"
                        );
                    }
                }
            }
        }
        Command::Volshell { image } => {
            let image = MemoryImage::open(image)?;
            mae::volshell::run_volshell(&image)?;
        }
        Command::MachOInfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macho_info(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status:        {}", report.status);
                println!("Magic:         0x{:08x}", report.magic);
                println!("Architecture:  {}-bit", report.architecture_bits);
                println!("CPU type:      {}", report.cpu_type);
                println!("CPU subtype:   {}", report.cpu_subtype);
                println!("File type:     {}", report.file_type);
                println!("Flags:         0x{:08x}", report.flags);
                println!("Load commands: {}", report.load_command_count);
                println!("Segments:      {}", report.segment_count);
                println!(
                    "File Offset          Memory Offset        File Size            Memory Size          Name"
                );
                for segment in &report.segments {
                    println!(
                        "0x{:016x} 0x{:016x} 0x{:016x} 0x{:016x} {}{}",
                        segment.file_offset,
                        segment.memory_address,
                        segment.file_size,
                        segment.memory_size,
                        segment.name,
                        if segment.file_range_in_bounds {
                            ""
                        } else {
                            " [file range unavailable]"
                        },
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic:     {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation:     {limitation}");
                }
            }
        }
        Command::LayerWriter {
            image,
            list,
            output,
            block_size,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            if list {
                let layer = list_layers(&image);
                if json {
                    emit(&layer, true)?;
                } else {
                    println!("Layer:         {}", layer.name);
                    println!("Type:          {}", layer.layer_type);
                    println!("Size:          {} bytes", layer.size);
                    println!("Mapped ranges: {}", layer.mapped_ranges);
                }
            } else {
                let layer = list_layers(&image);
                let destination =
                    output.unwrap_or_else(|| PathBuf::from(format!("{}.raw", layer.name)));
                let report = write_layer(&image, &destination, block_size)?;
                if json {
                    emit(&report, true)?;
                } else {
                    println!("Status:       {}", report.status);
                    println!(
                        "Layer:        {} ({})",
                        report.layer.name, report.layer.layer_type
                    );
                    println!("Output:       {}", report.destination.display());
                    println!("Bytes:        {}", report.bytes_written);
                    for limitation in report.limitations {
                        println!("Limitation:   {limitation}");
                    }
                }
            }
        }
        Command::FrameworkInfo { json } => {
            let report = framework_info();
            if json {
                emit(&report, true)?;
            } else {
                println!("Framework: {} {}", report.framework, report.version);
                println!("Build target: {}/{}", report.target_os, report.target_arch);
                println!("Registered extractors: {}", report.extractor_count);
                for extractor in report.extractors {
                    println!("{}: {}", extractor.id, extractor.description);
                    println!("  State: {:?}", extractor.state);
                    println!("  Limits: {}", extractor.limitations);
                }
            }
        }
        Command::ConfigWriter {
            image,
            output_directory,
            extra,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = mae::config_writer::write_config(&image, output_directory, extra)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Output: {}", report.output_path.display());
                println!(
                    "Mode:   {}",
                    if report.extra { "extra" } else { "standard" }
                );
                for (key, value) in &report.configuration {
                    println!("{key}: {}", serde_json::to_string(value)?);
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Vmscan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_vmscan(&image, max_results);
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Physical pages scanned: {}", report.scanned_pages);
                println!("VMCS candidates: {}", report.hit_count);
                for hit in report.hits {
                    println!(
                        "{} revision={} physical=0x{:x} EPT=0x{:x} guest_CR3=0x{:x}",
                        hit.architecture,
                        hit.revision_id,
                        hit.physical_offset,
                        hit.ept,
                        hit.guest_cr3
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Analyze { image, json, save } => {
            let report = analyze_image(image)?;
            if let Some(path) = &save {
                save_analysis_report(&report, path)?;
            }
            if json {
                emit(&report, true)?;
            } else {
                if let Some(path) = save {
                    println!("Saved analysis snapshot: {}", path.display());
                }
                println!(
                    "Image: {} ({} bytes, {:?})",
                    report.image.path.display(),
                    report.image.size_bytes,
                    report.image.format
                );
                println!("Analysis status: {}", report.status);
                if let Some(os) = report.os_assessment {
                    println!("OS assessment: {} ({})", os.family, os.confidence);
                    for item in os.evidence {
                        println!(
                            "  evidence: {} at file offset 0x{:x} ({:?})",
                            item.matched, item.offset, item.encoding
                        );
                    }
                } else {
                    println!("OS assessment: unknown");
                }
                for artifact in report.artifact_summaries {
                    println!(
                        "Artifact scan: {} status={} count={} partial={}{}",
                        artifact.extractor,
                        artifact.status,
                        artifact.count,
                        artifact.partial_count,
                        if artifact.truncated { " truncated" } else { "" }
                    );
                    if let Some(source) = artifact.profile_source {
                        println!("  context: {source}");
                    }
                    for example in artifact.examples {
                        println!("  {example}");
                    }
                    for limitation in artifact.limitations {
                        println!("  limitation: {limitation}");
                    }
                }
                for item in report.observations {
                    println!("Observation: {item}");
                }
                for item in report.limitations {
                    println!("Limitation:  {item}");
                }
            }
        }
        Command::Search {
            image,
            query,
            encoding,
            max_hits,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let hits = search_image(
                &image,
                &query,
                &encoding.search_encodings(),
                max_hits.clamp(1, 100_000),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "extractor":"memory_search",
                        "status":if hits.truncated {"incomplete"} else if hits.hits.is_empty() {"not_found_after_completed_checks"} else {"found"},
                        "hits":hits.hits,
                        "truncated":hits.truncated
                    }))?
                );
            } else if hits.hits.is_empty() {
                println!("No exact match found after completed ASCII/UTF-16LE search.");
            } else {
                println!("Offset             Encoding   Match");
                for hit in &hits.hits {
                    println!(
                        "0x{:016x}  {:<10?} {}",
                        hit.offset, hit.encoding, hit.matched
                    );
                }
                if hits.truncated {
                    println!("Additional matches may exist; increase --max-hits to inspect more.");
                }
            }
        }
        Command::Strings {
            image,
            min_chars,
            max_results,
            encoding,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let (ascii, utf16) = encoding.string_flags();
            let strings = extract_image_strings(
                &image,
                min_chars.clamp(2, 1024),
                max_results.clamp(1, 100_000),
                ascii,
                utf16,
            )?;
            let truncated = strings.len() == max_results.clamp(1, 100_000);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "extractor":"memory_strings",
                        "status":if truncated {"incomplete"} else if strings.is_empty() {"not_found_after_completed_checks"} else {"found"},
                        "result_limit":max_results.clamp(1, 100_000),
                        "truncated":truncated,
                        "strings":strings
                    }))?
                );
            } else {
                println!("Offset             Encoding   String");
                for string in &strings {
                    let encoding = match string.encoding {
                        StringEncoding::Ascii => "ASCII",
                        StringEncoding::Utf16Le => "UTF-16LE",
                    };
                    println!("0x{:016x}  {:<10} {}", string.offset, encoding, string.text);
                }
                if truncated {
                    println!("Output limit reached; the image scan may be incomplete.");
                } else if strings.is_empty() {
                    println!("No matching strings found after scanning the image.");
                }
            }
        }
        Command::Files {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_file_artifacts(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("File offset        Format       Declared size       Name");
                for artifact in report.artifacts {
                    println!(
                        "0x{:016x}  {:<12} {:<18} {}",
                        artifact.file_offset,
                        artifact.format,
                        artifact
                            .declared_size_bytes
                            .map_or_else(|| "unknown".into(), |size| size.to_string()),
                        artifact.filename.as_deref().unwrap_or("-")
                    );
                    println!("  Validation: {}", artifact.validation);
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::ExtractFile {
            image,
            file_offset,
            destination,
            max_results,
            json,
        } => {
            let offset = parse_file_offset(&file_offset)?;
            let image = MemoryImage::open(image)?;
            let candidates = scan_file_artifacts(&image, max_results)?;
            let artifact = candidates
                .artifacts
                .iter()
                .find(|artifact| artifact.file_offset == offset)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no supported candidate at file offset 0x{offset:x} in the scanned result set ({} results, truncated={})",
                        candidates.artifacts.len(),
                        candidates.truncated
                    )
                })?;
            let exported = export_file_artifact(&image, artifact, destination)?;
            if json {
                emit(&exported, true)?;
            } else {
                println!("Output: {}", exported.output_path.display());
                println!("Format: {} ({})", exported.format, exported.extraction_kind);
                println!("Source file offset: 0x{:x}", exported.source_file_offset);
                println!("Bytes written: {}", exported.bytes_written);
                println!("SHA-256: {}", exported.sha256);
            }
        }
        Command::Banners {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = extract_banners(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Banners: {}", report.banner_count);
                for banner in report.banners {
                    println!(
                        "0x{:016x}  {}",
                        banner.physical_address.unwrap_or(banner.file_offset),
                        banner.banner
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxBanner {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = extract_linux_banners(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for banner in report.banners {
                    println!("0x{:016x}  {}", banner.file_offset, banner.banner);
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxLimeInfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_lime_info(&image);
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for segment in report.segments {
                    println!(
                        "0x{:016x} 0x{:016x} 0x{:x}",
                        segment.memory_start, segment.memory_end, segment.size
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxAslrShift { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_aslr_shift(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("Architecture: {}", report.architecture.unwrap_or("unknown"));
                println!(
                    "Profile init_task: {}",
                    report
                        .profile_init_task
                        .map_or_else(|| "unknown".into(), |value| format!("0x{value:x}"))
                );
                println!(
                    "Runtime init_task: {}",
                    report
                        .runtime_init_task
                        .map_or_else(|| "unknown".into(), |value| format!("0x{value:x}"))
                );
                println!(
                    "Physical init_task: {}",
                    report
                        .physical_init_task
                        .map_or_else(|| "unknown".into(), |value| format!("0x{value:x}"))
                );
                println!(
                    "Virtual shift: {}",
                    report
                        .virtual_shift
                        .map_or_else(|| "unknown".into(), |value| format!("{value:#x}"))
                );
                println!(
                    "Physical shift: {}",
                    report
                        .physical_shift
                        .map_or_else(|| "unknown".into(), |value| format!("{value:#x}"))
                );
                println!(
                    "Physical-shift reference base: 0x{:x}",
                    report.physical_shift_reference_virtual_base
                );
                if let Some(diagnostic) = report.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxArp {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_arp(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Profile: {}",
                    report.profile_source.as_deref().unwrap_or("unknown")
                );
                println!("Neighbor tables: {}", report.table_count);
                println!("Buckets scanned: {}", report.bucket_count);
                println!("Entries: {}", report.neighbor_count);
                println!("IP address                         MAC address         Device");
                for entry in report.entries {
                    println!(
                        "{:<35} {:<19} {}",
                        entry.ip_address, entry.mac_address, entry.device
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxThreads {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_threads(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Processes: {}  Threads: {}",
                    report.process_count, report.thread_count
                );
                for entry in report.entries {
                    println!(
                        "process={} name={} thread={} name={} class={:?} file=0x{:x} physical={:?} kernel_va={:?} addr_limit={:?} uid={:?} gid={:?} euid={:?}",
                        entry.tgid,
                        entry.process_name,
                        entry.thread_pid,
                        entry.thread_name,
                        entry.thread_classification,
                        entry.thread_file_offset,
                        entry.thread_physical_address,
                        entry.thread_kernel_virtual_address,
                        entry.addr_limit,
                        entry.uid,
                        entry.gid,
                        entry.euid
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcesses {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_processes(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Active task list: status={} count={}",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                if let Some(diagnostic) = report.active_list_diagnostic {
                    println!("  {diagnostic}");
                }
                println!(
                    "File offset        PID      TGID     PPID     UID      GID      EUID     EGID     Kernel VA        Active   Command"
                );
                for task in report.tasks {
                    println!(
                        "0x{:016x}  {:<8} {:<8} {:<8} {:<8} {:<8} {:<8} {:<8} {:<16} {:<8} {}",
                        task.file_offset,
                        task.pid,
                        task.tgid,
                        task.parent_pid
                            .map_or_else(|| "?".to_string(), |pid| pid.to_string()),
                        task.credentials
                            .as_ref()
                            .and_then(|cred| cred.uid)
                            .map_or_else(|| "?".to_string(), |id| id.to_string()),
                        task.credentials
                            .as_ref()
                            .and_then(|cred| cred.gid)
                            .map_or_else(|| "?".to_string(), |id| id.to_string()),
                        task.credentials
                            .as_ref()
                            .and_then(|cred| cred.euid)
                            .map_or_else(|| "?".to_string(), |id| id.to_string()),
                        task.credentials
                            .as_ref()
                            .and_then(|cred| cred.egid)
                            .map_or_else(|| "?".to_string(), |id| id.to_string()),
                        task.kernel_virtual_address
                            .map_or_else(|| "?".to_string(), |address| format!("0x{address:016x}")),
                        task.active_list_member.map_or_else(
                            || "?".to_string(),
                            |active| if active { "yes" } else { "no" }.to_string()
                        ),
                        task.comm
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPsList {
            image,
            pids,
            threads,
            decorate_comm,
            dump,
            output_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_pslist_with_dump(
                &image,
                &pids,
                threads,
                decorate_comm,
                max_results,
                dump,
                output_directory.as_deref(),
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!("Active task list: {}", report.active_list_status);
                println!("Tasks: {} / {}", report.task_count, report.candidate_count);
                if let Some(dump) = report.executable_dump.as_ref() {
                    println!("Executable dump status: {}", dump.status);
                    println!("Executables written: {}", dump.file_count);
                    println!("Dump bytes written: {}", dump.bytes_written);
                    for file in &dump.files {
                        println!(
                            "  PID {} {} -> {} [{}]",
                            file.pid,
                            file.comm,
                            file.destination.display(),
                            file.status
                        );
                    }
                }
                println!(
                    "OFFSET (V)        DTB (P)           PID      TID      PPID     UID      GID      EUID     EGID     CREATION TIME              COMM"
                );
                for task in report.tasks {
                    println!(
                        "{} {:<16} {:<8} {:<8} {:<8} {:<8} {:<8} {:<8} {:<8} {:<26} {}",
                        task.offset
                            .map_or_else(|| "?".into(), |value| format!("0x{value:016x}")),
                        task.dtb
                            .map_or_else(|| "N/A".into(), |value| format!("0x{value:016x}")),
                        task.pid,
                        task.tid,
                        task.ppid
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        task.uid
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        task.gid
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        task.euid
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        task.egid
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        task.creation_time.as_deref().unwrap_or("N/A"),
                        task.comm,
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPsScan {
            image,
            pids,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_psscan(&image, &pids, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!(
                    "Candidates: {} / {}",
                    report.task_count, report.candidate_count
                );
                println!("Candidate source: {}", report.candidate_source);
                println!("Candidate scan: {}", report.candidate_scan_status);
                println!("Scheduler signatures: {}", report.scheduler_signature_count);
                println!("Active task list: {}", report.active_list_status);
                println!(
                    "OFFSET (P)        PID      TID      PPID     COMM                 EXIT_STATE"
                );
                for task in report.tasks {
                    println!(
                        "{} {:<8} {:<8} {:<8} {:<20} {}",
                        task.offset
                            .map_or_else(|| "?".into(), |value| format!("0x{value:016x}")),
                        task.pid,
                        task.tid,
                        task.ppid
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        task.comm,
                        task.exit_state
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPsListCache {
            image,
            pids,
            unallocated,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_pslist_cache(&image, &pids, max_results, unallocated)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Cache status: {}", report.cache_status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!(
                    "Tasks: {} / {}",
                    report.task_count, report.cache_candidate_count
                );
                println!(
                    "OFFSET (V)        PID      TID      PPID     COMM                 ALLOCATED ACTIVE_LIST"
                );
                for task in report.tasks {
                    println!(
                        "0x{:016x} {:<8} {:<8} {:<8} {:<20} {:<9} {}",
                        task.offset,
                        task.pid,
                        task.tid,
                        task.ppid.map_or_else(|| "?".into(), |pid| pid.to_string()),
                        task.comm,
                        task.allocated,
                        task.active_list_member
                            .map_or_else(|| "unknown".into(), |member| member.to_string())
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCapabilities {
            image,
            pids,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_capabilities(
                &image,
                (!pids.is_empty()).then_some(pids.as_slice()),
                max_results,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Active task list: status={} count={}",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                println!(
                    "Name                 TID      PID      PPID     EUID     Inheritable  Permitted  Effective  Bounding   Ambient"
                );
                for row in report.rows {
                    let show = |set: Option<&mae::linux_credentials::LinuxCapabilitySet>| {
                        set.map_or_else(
                            || "?".to_string(),
                            |set| {
                                if set.names.is_empty() {
                                    "-".to_string()
                                } else {
                                    set.names.join(",")
                                }
                            },
                        )
                    };
                    println!(
                        "{:<20} {:<8} {:<8} {:<8} {:<8} {:<12} {:<10} {:<10} {:<10} {}",
                        row.name,
                        row.tid,
                        row.pid,
                        row.parent_pid
                            .map_or_else(|| "?".to_string(), |pid| pid.to_string()),
                        row.effective_uid
                            .map_or_else(|| "?".to_string(), |uid| uid.to_string()),
                        show(row.cap_inheritable.as_ref()),
                        show(row.cap_permitted.as_ref()),
                        show(row.cap_effective.as_ref()),
                        show(row.cap_bounding.as_ref()),
                        show(row.cap_ambient.as_ref())
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxStrings {
            image,
            pid,
            min_chars,
            max_results,
            encoding,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let (ascii, utf16le) = encoding.string_flags();
            let report = scan_linux_strings(
                &image,
                pid,
                min_chars.clamp(2, 1024),
                max_results,
                ascii,
                utf16le,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!(
                    "Strings scanned: {}; process-attributed: {}; rows: {}",
                    report.scanned_string_count, report.attributed_string_count, report.row_count
                );
                println!(
                    "File Offset        Physical Address  PID      Virtual Address    Encoding  String"
                );
                for row in &report.rows {
                    let encoding = match row.encoding {
                        StringEncoding::Ascii => "ASCII",
                        StringEncoding::Utf16Le => "UTF16LE",
                    };
                    println!(
                        "0x{:016x} {:>16} {:>8} {:>18} {:<8} {}",
                        row.file_offset,
                        row.physical_address
                            .map_or_else(|| "unknown".to_string(), |value| format!("0x{value:x}")),
                        row.process_id
                            .map_or_else(|| "unmapped".to_string(), |value| value.to_string()),
                        row.virtual_address
                            .map_or_else(|| "unknown".to_string(), |value| format!("0x{value:x}")),
                        encoding,
                        row.text
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxIoMem {
            image,
            max_results,
            volatility2,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = if volatility2 {
                scan_linux_iomem_volatility2(&image, max_results)?
            } else {
                scan_linux_iomem(&image, max_results)?
            };
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!("Resources: {}", report.resource_count);
                for resource in report.resources {
                    println!(
                        "{}{} 0x{:x}-0x{:x} resource_va=0x{:x}",
                        "  ".repeat(resource.depth),
                        resource.name.as_deref().unwrap_or("<unreadable>"),
                        resource.start,
                        resource.end,
                        resource.kernel_virtual_address
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxNetworkInterfaces {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_network_interfaces(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!("Interfaces: {}", report.interface_count);
                for interface in report.interfaces {
                    println!(
                        "{} index={} mac={} state={} mtu={} qdisc={} qlen={} flags={} netns={}",
                        interface.name,
                        interface.ifindex,
                        interface.mac_address.as_deref().unwrap_or("unavailable"),
                        interface.operational_state.as_deref().unwrap_or("unknown"),
                        interface.mtu,
                        interface.qdisc.as_deref().unwrap_or("unavailable"),
                        interface.transmit_queue_length,
                        interface.flags.join(","),
                        interface
                            .network_namespace_id
                            .map_or_else(|| "unknown".to_string(), |id| id.to_string())
                    );
                    for address in interface.addresses {
                        println!(
                            "  {}/{} scope={}",
                            address.address, address.prefix_length, address.scope
                        );
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxBoottime { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_boottime(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(boot_time) = report.boot_time_utc {
                    println!("Boot time (UTC): {boot_time}");
                }
                println!("Time-namespace status: {}", report.time_namespace_status);
                for entry in report.boot_times {
                    println!(
                        "Time namespace {:?} (representative PID {:?}): {}",
                        entry.time_namespace_id, entry.representative_pid, entry.boot_time_utc
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxKthreads {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_kthreads(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!("Active-list status: {}", report.active_list_status);
                println!("Kernel-thread candidates: {}", report.total_thread_count);
                for thread in report.threads {
                    println!(
                        "tid={} name={} active={:?} handler={} module={} module_base={} symbol={} resolution={} physical={:?} diagnostic={}",
                        thread.tid,
                        thread.name,
                        thread.active_list_member,
                        thread.handler_address.map_or_else(
                            || "unavailable".to_string(),
                            |address| format!("0x{address:016x}")
                        ),
                        thread.handler_module.as_deref().unwrap_or("unknown"),
                        thread.handler_module_base.map_or_else(
                            || "unknown".to_string(),
                            |address| format!("0x{address:016x}")
                        ),
                        thread.handler_symbol.as_deref().unwrap_or("unknown"),
                        thread.handler_resolution,
                        thread.task_physical_address,
                        thread.diagnostic.as_deref().unwrap_or("none")
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxKallsyms {
            image,
            max_results,
            core,
            modules,
            ftrace,
            bpf,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let sources = LinuxKallsymsSources::from_selection_flags(core, modules, ftrace, bpf);
            let report = scan_linux_kallsyms_with_sources(&image, max_results, sources)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!("Sources: {}", report.selected_sources.join(", "));
                println!("Symbols recovered: {}", report.symbols.len());
                println!("Core symbols: {}", report.core_symbol_count);
                println!(
                    "Module symbols: {} (module scan {}, symbol scan {})",
                    report.module_symbol_count,
                    report.module_scan_status,
                    report.module_symbol_status
                );
                println!(
                    "BPF symbols: {} (scan {})",
                    report.bpf_symbol_count, report.bpf_symbol_status
                );
                println!(
                    "Ftrace symbols: {} (scan {})",
                    report.ftrace_symbol_count, report.ftrace_symbol_status
                );
                for symbol in report.symbols {
                    println!(
                        "0x{:016x} {}/{} {} size={} exported={:?} {}",
                        symbol.address,
                        symbol.subsystem,
                        symbol.module_name,
                        symbol.symbol_type.unwrap_or('?'),
                        symbol
                            .size
                            .map_or_else(|| "unknown".to_string(), |size| size.to_string()),
                        symbol.exported,
                        symbol.name.as_deref().unwrap_or("<unavailable>")
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxVmcoreinfo {
            image,
            max_entries,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_vmcoreinfo(&image, max_entries);
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("VMCOREINFO notes: {}", report.note_count);
                println!("Entries: {}", report.entry_count);
                for entry in report.entries {
                    println!("0x{:x} {}={}", entry.note_offset, entry.key, entry.value);
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxElfs {
            image,
            pid,
            dump_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                scan_linux_elfs_with_dump(&image, pid, max_results, dump_directory.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Active-list status: {}", report.active_list_status);
                println!(
                    "ELF mappings: {} ({} valid headers, {} metadata errors)",
                    report.mapping_count,
                    report.candidate_region_count,
                    report.metadata_error_count
                );
                if report.dump_status != "disabled" {
                    println!(
                        "ELF dumps: {} ({}, {} bytes)",
                        report.dump_file_count, report.dump_status, report.dump_bytes_written
                    );
                }
                for mapping in report.mappings {
                    println!(
                        "pid={} process={} VMA=0x{:x}-0x{:x} LOAD={}-{} name={} path={} status={} output={}",
                        mapping.pid,
                        mapping.process,
                        mapping.vma_start,
                        mapping.vma_end,
                        mapping
                            .load_start
                            .map_or_else(|| "unavailable".into(), |value| format!("0x{value:x}")),
                        mapping
                            .load_end
                            .map_or_else(|| "unavailable".into(), |value| format!("0x{value:x}")),
                        mapping
                            .soname
                            .as_deref()
                            .or(mapping.path.as_deref())
                            .unwrap_or("unavailable"),
                        mapping.path.as_deref().unwrap_or("unavailable"),
                        mapping.metadata_status,
                        mapping.file_output
                    );
                    println!("  Needed: {}", mapping.needed.join(","));
                    if let Some(diagnostic) = mapping.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
                for diagnostic in report.dump_diagnostics {
                    println!("Dump diagnostic: {diagnostic}");
                }
            }
        }
        Command::RegexScan {
            image,
            pattern,
            max_size,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = regex_scan_image(&image, &pattern, max_size, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Matches: {}", report.hit_count);
                for hit in report.hits {
                    println!(
                        "file=0x{:x} physical={} length={} text={:?} hex={}",
                        hit.file_offset,
                        hit.physical_address.map_or_else(
                            || "unknown".to_string(),
                            |address| format!("0x{address:x}")
                        ),
                        hit.match_length,
                        hit.text,
                        hit.bytes_hex
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Patcher {
            image,
            patch_file,
            max_pages,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_patcher(&image, patch_file, max_pages)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Pages scanned: {}", report.pages_scanned);
                println!("Matched rules: {}", report.matched_rules);
                for found in &report.matches {
                    println!(
                        "{} page={} file=0x{:x}",
                        found.name,
                        found
                            .page_address
                            .map_or_else(|| "unmapped".into(), |address| format!("0x{address:x}")),
                        found.source_file_offset
                    );
                    for patch in &found.patches {
                        println!(
                            "  +0x{:03x}: {} -> {}",
                            patch.offset_in_page, patch.before_hex, patch.after_hex
                        );
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::YaraScan {
            image,
            rule_file,
            max_results,
            overlap,
            timeout_ms,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let source = std::fs::read_to_string(&rule_file)?;
            let report = scan_yara_image(&image, &source, max_results, overlap, timeout_ms)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Rules: {}", report.rule_count);
                println!("Matches: {}", report.match_count);
                for hit in report.matches {
                    println!(
                        "rule={} namespace={} pattern={} image=0x{:x} physical={} length={}",
                        hit.rule,
                        hit.namespace,
                        hit.pattern.as_deref().unwrap_or("<condition>"),
                        hit.image_offset,
                        hit.physical_address
                            .map_or_else(|| "unknown".into(), |address| format!("0x{address:x}")),
                        hit.match_length
                            .map_or_else(|| "-".into(), |length| length.to_string())
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPstree {
            image,
            max_results,
            pid,
            threads,
            decorate_comm,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_process_tree_with_options(
                &image,
                max_results,
                &pid,
                threads,
                decorate_comm,
            )?;
            emit_process_tree(&report, json)?;
        }
        Command::MacosProcesses {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_processes(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(slide) = report.kaslr_slide {
                    println!("KASLR slide: 0x{slide:x}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("PID      PPID     PGID     UID      GID      Kernel VA        Name");
                for process in report.processes {
                    println!(
                        "{:<8} {:<8} {:<8} {:<8} {:<8} 0x{:016x} {}",
                        process.pid,
                        process.parent_pid,
                        process.process_group_id,
                        process.user_id,
                        process.group_id,
                        process.kernel_virtual_address,
                        process.name
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosMemdump {
            image,
            pid,
            output_dir,
            max_processes,
            max_bytes_per_process,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = dump_macos_process_memory(
                &image,
                pid,
                &output_dir,
                max_processes,
                max_bytes_per_process,
                None,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Process dumps: {}", report.process_count);
                for process in report.processes {
                    println!(
                        "PID {} {} {} bytes={} sha256={} status={}",
                        process.pid,
                        process.process_name,
                        process.output_path.display(),
                        process.bytes_written,
                        process.sha256,
                        process.status
                    );
                    for segment in process.segments {
                        println!(
                            "  file+0x{:x} -> 0x{:x}-0x{:x}",
                            segment.file_offset, segment.virtual_start, segment.virtual_end
                        );
                    }
                    for (start, end) in process.missing_ranges {
                        println!("  missing 0x{start:x}-0x{end:x}");
                    }
                    for diagnostic in process.diagnostics {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDevfs {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_devfs(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Device nodes: {}", report.device_count);
                println!("Handlers: {}", report.handler_count);
                for row in report.handlers {
                    println!(
                        "{} vnode=0x{:x} dev={}:{} cdevsw=0x{:x} {}=0x{:x} symbol={} module={}",
                        row.device_path,
                        row.vnode_address,
                        row.device_major,
                        row.device_minor,
                        row.cdevsw_address,
                        row.callback,
                        row.handler_address,
                        row.kernel_symbol.as_deref().unwrap_or("?"),
                        row.module.as_deref().unwrap_or("?")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosLibrarydump {
            image,
            output_dir,
            pid,
            base,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let base = base.as_deref().map(parse_file_offset).transpose()?;
            let report = dump_macos_libraries(&image, &output_dir, pid, base, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Library dumps: {}", report.library_count);
                for dump in report.dumps {
                    println!(
                        "PID {} {} base=0x{:x} {} bytes={} status={}",
                        dump.pid,
                        dump.process_name,
                        dump.image_load_address,
                        dump.output_path.display(),
                        dump.bytes_written,
                        dump.status
                    );
                    if let Some(diagnostic) = dump.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                    for (start, end) in dump.missing_ranges {
                        println!("  missing 0x{start:x}-0x{end:x}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosProcdump {
            image,
            pid,
            output_dir,
            max_processes,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                dump_macos_process_executables(&image, pid, &output_dir, max_processes, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Executable dumps: {}", report.process_count);
                for dump in report.dumps {
                    println!(
                        "PID {} {} {} bytes={} sha256={} status={}",
                        dump.pid,
                        dump.process_name,
                        dump.output_path.display(),
                        dump.bytes_written,
                        dump.sha256,
                        dump.status
                    );
                    if let Some(diagnostic) = dump.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                    for (start, end) in dump.missing_ranges {
                        println!("  missing 0x{start:x}-0x{end:x}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosModdump {
            image,
            regex,
            ignore_case,
            output_dir,
            max_results,
            max_bytes,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = dump_macos_modules(
                &image,
                regex.as_deref(),
                ignore_case,
                &output_dir,
                max_results,
                max_bytes,
                None,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Matched: {}  dumped: {}",
                    report.modules_matched,
                    report.modules_dumped.len()
                );
                for module in report.modules_dumped {
                    println!(
                        "{} 0x{:016x} {} bytes={} sha256={} status={}",
                        module.name,
                        module.module_address,
                        module.output_path.display(),
                        module.bytes_written,
                        module.sha256,
                        module.status
                    );
                    for (start, end) in module.missing_ranges {
                        println!("  missing 0x{start:x}-0x{end:x}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosLsmod {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_lsmod(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Modules: {}", report.modules.len());
                println!("Kernel VA         Size       Name");
                for module in report.modules {
                    println!(
                        "0x{:016x} {:<10} {}",
                        module.kernel_virtual_address, module.size, module.name
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosLsmodIokit {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_lsmod_iokit(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("IOKit modules: {}", report.modules.len());
                for module in report.modules {
                    println!(
                        "0x{:016x} kmod={} version=0x{:016x} {}",
                        module.oskext_address,
                        module
                            .kmod_info_address
                            .map(|v| format!("0x{v:016x}"))
                            .unwrap_or_else(|| "unavailable".into()),
                        module.version_raw,
                        module.path.as_deref().unwrap_or("<path unavailable>")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosNotifiers {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_notifiers(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Notifications: {}", report.notifiers.len());
                for row in report.notifiers {
                    println!(
                        "{} handler=0x{:016x} {} {} matches=[{}]",
                        row.notification,
                        row.handler_address,
                        row.status,
                        row.handler_symbol
                            .as_deref()
                            .or(row.module.as_deref())
                            .unwrap_or("unknown"),
                        row.matches.join(",")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosGkextmap {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_gkextmap(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kext map: {}",
                    report
                        .map_address
                        .map(|a| format!("0x{a:016x}"))
                        .unwrap_or_else(|| "unavailable".into())
                );
                println!("Mapped entries: {}", report.entry_count);
                println!("Entry start         End                 Mach-O  Module");
                for entry in report.entries {
                    println!(
                        "0x{:016x} 0x{:016x} {} {}",
                        entry.start,
                        entry.end,
                        if entry.macho_header { "yes" } else { "no" },
                        entry.module_name.as_deref().unwrap_or("unmatched")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::MacosIpFilters {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_ip_filters(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Filters: {}  Callbacks: {}",
                    report.filter_count, report.callback_count
                );
                println!("Family Filter Operation Address           Status Attribution");
                for callback in report.callbacks {
                    println!(
                        "{} {} {} 0x{:016x} {} {}",
                        callback.family,
                        callback.filter_name,
                        callback.operation,
                        callback.address,
                        callback.status,
                        callback
                            .kernel_symbol
                            .or(callback.kext_name)
                            .unwrap_or_else(|| "unresolved".into())
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::MacosInterestHandlers {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_interest_handlers(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Registry entries: {}  handlers: {}",
                    report.registry_entries,
                    report.handlers.len()
                );
                for handler in report.handlers {
                    println!(
                        "{} {} handler=0x{:016x} {} {}",
                        handler.service_name,
                        handler.interest,
                        handler.handler_address,
                        handler.status,
                        handler
                            .handler_symbol
                            .as_deref()
                            .or(handler.module.as_deref())
                            .unwrap_or("unknown")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosKernelClasses {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_kernel_classes(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Classes: {}  Vtable entries: {}",
                    report.class_count,
                    report.classes.len()
                );
                for entry in report.classes {
                    println!(
                        "{}[{}] 0x{:016x} {} {}",
                        entry.class_name,
                        entry.vtable_index,
                        entry.handler_address,
                        entry.status,
                        entry
                            .handler_symbol
                            .as_deref()
                            .or(entry.module.as_deref())
                            .unwrap_or("unknown")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosMounts {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_mounts(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Mounts: {}", report.mounts.len());
                println!("Device                 Mount Point            Type");
                for mount in report.mounts {
                    println!(
                        "{:<22} {:<22} {}",
                        mount.device, mount.mount_point, mount.file_system_type
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosSysctl {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_sysctl(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Sysctls: {}", report.sysctls.len());
                println!("Name                 Number Perms Handler          Value");
                for entry in report.sysctls {
                    let handler = entry
                        .handler_address
                        .map(|address| format!("0x{address:016x}"))
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<20} {:<6} {:<5} {:<16} {}",
                        entry.name, entry.number, entry.permissions, handler, entry.value
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosKauth {
            image,
            max_scopes,
            max_listeners,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_kauth(&image, max_scopes, max_listeners, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Scopes: {}", report.scopes.len());
                println!("Listeners: {}", report.listeners.len());
                println!("Scope                 Listener count Callback");
                for scope in report.scopes {
                    let callback = scope
                        .callback
                        .map(|address| format!("0x{address:016x}"))
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<21} {:<14} {}",
                        scope.identifier, scope.listener_count, callback
                    );
                }
                for listener in report.listeners {
                    println!(
                        "  {} idata={} callback=0x{:016x}",
                        listener.scope_identifier,
                        listener
                            .idata
                            .map(|address| format!("0x{address:016x}"))
                            .unwrap_or_else(|| "-".to_string()),
                        listener.callback
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosKevents {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_kevents(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Processes scanned: {}", report.process_count);
                println!("Knotes visited: {}", report.knote_count);
                println!("Events: {}", report.events.len());
                println!("PID      Process          Ident              Filter        Context");
                for event in report.events {
                    println!(
                        "{:<8} {:<16} 0x{:016x} {:<13} {}",
                        event.process_id,
                        event.process_name,
                        event.identifier,
                        event.filter,
                        event.context
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosThreads {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_threads(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Processes scanned: {}", report.process_count);
                println!("Threads: {}", report.thread_count);
                println!(
                    "PID      Process          TID              State   Priority  Continuation       Kernel stack"
                );
                for thread in report.threads {
                    println!(
                        "{:<8} {:<16} {:<16} {:<7} {:<9} {} {}",
                        thread.process_id,
                        thread.process_name,
                        thread
                            .thread_id
                            .map_or_else(|| "-".into(), |value| value.to_string()),
                        thread
                            .state
                            .map_or_else(|| "-".into(), |value| value.to_string()),
                        thread
                            .priority
                            .map_or_else(|| "-".into(), |value| value.to_string()),
                        thread
                            .continuation
                            .map_or_else(|| "-".into(), |value| format!("0x{value:016x}")),
                        thread
                            .kernel_stack
                            .map_or_else(|| "-".into(), |value| format!("0x{value:016x}")),
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosTasks {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_tasks(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Task entries: {}", report.task_count);
                println!("BSD processes: {}", report.process_count);
                println!("allproc fallback rows: {}", report.allproc_fallback_count);
                println!(
                    "Source           PID      PPID     UID      GID      Process          Task               proc"
                );
                for process in report.processes {
                    println!(
                        "{:<16} {:<8} {:<8} {:<8} {:<8} {:<16} 0x{:016x} 0x{:016x}",
                        process.source,
                        process.process_id,
                        process.parent_process_id,
                        process.user_id,
                        process.group_id,
                        process.name,
                        process.task_address,
                        process.process_address
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosPsxview {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_psxview(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("allproc records: {}", report.allproc_count);
                println!("allproc view status: {}", report.allproc_status);
                println!("task-list records: {}", report.task_view_count);
                println!("task-list view status: {}", report.task_view_status);
                println!("PID hash records: {}", report.pid_hash_count);
                println!("PID hash view status: {}", report.pid_hash_status);
                println!("Process-group hash records: {}", report.pgrp_hash_count);
                println!("Process-group view status: {}", report.pgrp_hash_status);
                println!("Session leaders: {}", report.session_leader_count);
                println!("Session view status: {}", report.session_view_status);
                println!("Discrepancies: {}", report.discrepancy_count);
                println!(
                    "Address           PID      Process          allproc tasks pid-hash pgrp-hash session metadata-conflict"
                );
                for process in report.processes {
                    println!(
                        "0x{:016x} {:<8} {:<16} {:<7} {:<5} {:<8} {:<9} {:<7} {}",
                        process.process_address,
                        process.process_id,
                        process.process_name,
                        process
                            .in_allproc
                            .map_or("?", |member| if member { "yes" } else { "no" }),
                        process
                            .in_tasks
                            .map_or("?", |member| if member { "yes" } else { "no" }),
                        process
                            .in_pid_hash
                            .map_or("?", |member| if member { "yes" } else { "no" }),
                        process.in_pgrp_hash.map_or("?", |member| if member {
                            "yes"
                        } else {
                            "no"
                        }),
                        process
                            .in_sessions
                            .map_or("?", |member| if member { "yes" } else { "no" }),
                        process.metadata_conflict
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosPidHash {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_pid_hash(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("PID buckets: {}", report.bucket_count);
                println!("Processes: {}", report.process_count);
                println!("Address           PID      Process          Bucket");
                for process in report.processes {
                    println!(
                        "0x{:016x} {:<8} {:<16} {}",
                        process.process_address,
                        process.process_id,
                        process.process_name,
                        process.bucket_index
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosPgrpHash {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_pgrp_hash(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Process-group buckets: {}", report.bucket_count);
                println!("Groups: {}", report.group_count);
                println!("Processes: {}", report.process_count);
                println!("Address           PID      PGID     Process          Bucket");
                for process in report.processes {
                    println!(
                        "0x{:016x} {:<8} {:<8} {:<16} {}",
                        process.process_address,
                        process.process_id,
                        process.process_group_id,
                        process.process_name,
                        process.bucket_index
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosSessions {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_sessions(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Buckets: {}", report.bucket_count);
                println!("Sessions: {}", report.session_count);
                println!("Session leaders: {}", report.leader_count);
                println!("Session  SID      Login                          Leader PID Process");
                for session in report.sessions {
                    let (pid, name) = session
                        .leader
                        .map_or((String::from("-"), String::from("-")), |leader| {
                            (leader.process_id.to_string(), leader.process_name)
                        });
                    println!(
                        "0x{:016x} {:<8} {:<30} {:<10} {}",
                        session.session_address, session.session_id, session.login_name, pid, name
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosOrphanThreads {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_orphan_threads(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Processes scanned: {}", report.process_count);
                println!("Threads checked: {}", report.checked_thread_count);
                println!("Unknown mappings: {}", report.unknown_thread_count);
                println!(
                    "PID      Process          TID              Continuation       Mapping                    Status"
                );
                for thread in report.threads {
                    println!(
                        "{:<8} {:<16} {:<16} 0x{:016x} {:<26} {}",
                        thread.process_id,
                        thread.process_name,
                        thread
                            .thread_id
                            .map_or_else(|| "-".into(), |value| value.to_string()),
                        thread.continuation,
                        thread.mapping,
                        thread.status
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosLsof {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_lsof(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Processes scanned: {}", report.process_count);
                println!("Open descriptors: {}", report.open_files.len());
                println!("PID      Process          FD   Path");
                for entry in report.open_files {
                    println!(
                        "{:<8} {:<16} {:<4} {}",
                        entry.process_id, entry.process_name, entry.descriptor, entry.path
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosListFiles {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_list_files(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Mounts: {}", report.mount_count);
                println!("Vnodes: {}", report.files.len());
                println!("Address           Path");
                for entry in report.files {
                    println!("0x{:016x} {}", entry.vnode_address, entry.path);
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosListZones {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_list_zones(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Zones: {}", report.zone_count);
                println!("Name                       Active       Free      Element");
                for zone in report.zones {
                    println!(
                        "{:<26} {:>8} {:>10} {:>11}",
                        zone.name.as_deref().unwrap_or("?"),
                        zone.active_count,
                        zone.free_count
                            .map_or_else(|| "N/A".to_string(), |n| n.to_string()),
                        zone.element_size
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDeadProcs {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_dead_processes(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Candidate freed proc records: {}", report.process_count);
                println!(
                    "Address            PID      PPID     PGID     UID      GID      State Name"
                );
                for process in report.processes {
                    println!(
                        "0x{:016x} {:>8} {:>8} {:>8} {:>8} {:>8} {:>5} {}{}",
                        process.object_address,
                        process.pid.map_or_else(|| "?".into(), |n| n.to_string()),
                        process
                            .parent_pid
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                        process
                            .process_group_id
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                        process
                            .user_id
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                        process
                            .group_id
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                        process
                            .state_code
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                        process.process_name.as_deref().unwrap_or("?"),
                        if process.active_process_address {
                            " [also-active]"
                        } else {
                            ""
                        }
                    );
                    for diagnostic in process.diagnostics {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDeadVnodes {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_dead_vnodes(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Candidate freed vnodes: {}", report.vnode_count);
                println!("Address            Parent             Type Flags      ID   Path");
                for vnode in report.vnodes {
                    println!(
                        "0x{:016x} 0x{:016x} {:>4} 0x{:08x} {:>6} {}{}",
                        vnode.vnode_address,
                        vnode.parent_address.unwrap_or(0),
                        vnode
                            .vnode_type
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                        vnode.flags.unwrap_or(0),
                        vnode.vnode_id.map_or_else(|| "?".into(), |n| n.to_string()),
                        vnode.path.as_deref().unwrap_or("?"),
                        if vnode.active_mount_member {
                            " [also-active]"
                        } else {
                            ""
                        }
                    );
                    for diagnostic in vnode.diagnostics {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDeadSockets {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_dead_sockets(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Candidate freed sockets: {}", report.socket_count);
                println!("Proto Family Local IP:Port       Remote IP:Port      State UNIX path");
                for socket in report.sockets {
                    println!(
                        "{:<5} {:>6} {:<22} {:<22} {:<12} {} [0x{:x}]",
                        socket.protocol.as_deref().unwrap_or("?"),
                        socket
                            .address_family
                            .map_or_else(|| "?".into(), |n| n.to_string()),
                        socket
                            .local_address
                            .as_ref()
                            .zip(socket.local_port)
                            .map_or_else(|| "".into(), |(a, p)| format!("{a}:{p}")),
                        socket
                            .remote_address
                            .as_ref()
                            .zip(socket.remote_port)
                            .map_or_else(|| "".into(), |(a, p)| format!("{a}:{p}")),
                        socket.tcp_state.as_deref().unwrap_or(""),
                        socket.unix_path.as_deref().unwrap_or(""),
                        socket.socket_address
                    );
                    for diagnostic in socket.diagnostics {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosKernelApiHooks {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_kernel_api_hooks(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Handlers: {}", report.handler_count);
                println!("Functions scanned: {}", report.functions_scanned);
                println!("Hook candidates: {}", report.hooks_found);
                for entry in report.entries {
                    println!(
                        "{}[{}] 0x{:016x} {} -> 0x{:016x} {}",
                        entry.table_name,
                        entry.index,
                        entry.function_address,
                        entry.function_symbol.as_deref().unwrap_or("<unnamed>"),
                        entry.target_address,
                        entry.redirect_type
                    );
                    println!("  Review: {}", entry.diagnostic);
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosKernelTables {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_kernel_tables(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Syscall slots: {}", report.syscall_slot_count);
                println!("Mach trap slots: {}", report.mach_trap_slot_count);
                println!("Non-null handlers: {}", report.handlers.len());
                println!("Table       Index Handler           Kernel symbol");
                for entry in report.handlers {
                    println!(
                        "{:<11} {:<5} 0x{:016x} {}",
                        entry.table_name,
                        entry.index,
                        entry.handler_address,
                        entry.handler_symbol.as_deref().unwrap_or("-")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosCheckMigTable { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_check_mig_table(&image, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(address) = report.table_address {
                    println!(
                        "MIG table: 0x{address:016x} ({} entries)",
                        report.declared_entries
                    );
                }
                println!("Non-null routines: {}", report.routines.len());
                for routine in report.routines {
                    println!(
                        "{:>4} 0x{:016x} {:<24} {}",
                        routine.index,
                        routine.routine_address,
                        routine.routine_name.as_deref().unwrap_or("<unresolved>"),
                        routine.classification
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosCheckFop {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_check_fop(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "VFS slots: {} scanned of {}",
                    report.vfs_slots_scanned, report.vfs_slots_declared
                );
                println!("Vnode operation vectors: {}", report.vnode_vectors_declared);
                println!("Handlers: {}", report.handlers.len());
                for row in report.handlers {
                    println!(
                        "{} {} {} 0x{:016x} {}",
                        row.source,
                        row.source_name,
                        row.operation,
                        row.handler_address,
                        row.handler_symbol.as_deref().unwrap_or("-")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosCheckSyscallShadow { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_check_syscall_shadow(&image, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!("Candidates: {}", report.candidates.len());
                for candidate in report.candidates {
                    println!(
                        "{} at 0x{:x}: references 0x{:x} (sysent 0x{:x}) -- {}",
                        candidate.dispatch_function,
                        candidate.instruction_address,
                        candidate.referenced_table_address,
                        candidate.expected_sysent_address,
                        candidate.instruction
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosSocketFilters {
            image,
            max_filters,
            max_handlers,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_socket_filters(&image, max_filters, max_handlers, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Filters: {}", report.filters_seen);
                println!("Callbacks: {}", report.handlers.len());
                println!(
                    "Filter           Name             Member          Socket           Handler          Symbol"
                );
                for entry in report.handlers {
                    println!(
                        "0x{:016x} {:<16} {:<15} {} {} {}",
                        entry.filter_address,
                        entry.name,
                        entry.member,
                        entry
                            .socket_address
                            .map(|address| format!("0x{address:016x}"))
                            .unwrap_or_else(|| "-".to_string()),
                        format!("0x{:016x}", entry.handler_address),
                        entry.handler_symbol.as_deref().unwrap_or("-")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosTrustedbsd {
            image,
            max_policies,
            max_handlers,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_trustedbsd(&image, max_policies, max_handlers, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!(
                    "Policies: {} of {} slots",
                    report.policies_seen, report.policy_slot_count
                );
                println!("Callbacks: {}", report.handlers.len());
                println!(
                    "Policy             Member                       Handler           Kernel symbol"
                );
                for entry in report.handlers {
                    println!(
                        "{:<18} {:<28} 0x{:016x} {}",
                        entry.policy_name,
                        entry.member,
                        entry.handler_address,
                        entry.handler_symbol.as_deref().unwrap_or("-")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosTimers {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_timers(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("CPUs: {}", report.cpu_count);
                println!("Timers: {}", report.timers.len());
                println!("CPU Timer            Handler          Deadline Entry time Symbol");
                for timer in report.timers {
                    println!(
                        "{:<3} 0x{:016x} 0x{:016x} {:<8} {:<10} {}",
                        timer.cpu_number,
                        timer.timer_address,
                        timer.handler_address,
                        timer.deadline,
                        timer.entry_time,
                        timer.handler_symbol.as_deref().unwrap_or("-")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosVfsEvents {
            image,
            max_watchers,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_vfsevents(&image, max_watchers, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Watcher slots: {}", report.watcher_slots);
                println!("Active watchers: {}", report.watchers.len());
                println!("PID      Process                          Events");
                for watcher in report.watchers {
                    println!(
                        "{:<8} {:<32} {}",
                        watcher.pid,
                        watcher.process_name,
                        watcher.events.join(",")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosPstree {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_process_tree(&image, max_results)?;
            emit_process_tree(&report, json)?;
        }
        Command::MacosProcessArguments {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_process_arguments(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!("Processes: {}", report.process_count);
                println!("With arguments: {}", report.nonempty_argument_count);
                println!("Unavailable: {}", report.unavailable_count);
                for process in report.processes {
                    println!(
                        "PID {} {} [{}]: {}",
                        process.pid,
                        process.name,
                        process.status,
                        process.arguments.as_deref().unwrap_or("<unavailable>")
                    );
                    if let Some(limitation) = process.limitation {
                        println!("  Limitation: {limitation}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosBash {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_bash(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Processes scanned: {}", report.processes_scanned);
                println!("History entries: {}", report.total_entry_count);
                for process in report.processes {
                    println!(
                        "PID {} {} [{}]",
                        process.pid, process.process_name, process.status
                    );
                    for entry in process.entries {
                        println!("  {} {}", entry.timestamp_unix_seconds, entry.command);
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosBashHash {
            image,
            pid,
            scan_all_processes,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_bash_hash(&image, pid, scan_all_processes, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Processes scanned: {}; tables: {}; entries: {}",
                    report.processes_scanned, report.table_count, report.entry_count
                );
                println!("PID      Process          Hits   Command                    Full path");
                for entry in &report.entries {
                    println!(
                        "{:<8} {:<16} {:>5}   {:<26} {}",
                        entry.pid, entry.process_name, entry.hits, entry.command, entry.full_path
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosVersion {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_version(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Kernel banners: {}", report.banner_count);
                for item in report.banners {
                    println!(
                        "0x{:x} physical={} {}",
                        item.image_offset,
                        item.physical_address
                            .map_or_else(|| "unknown".into(), |address| format!("0x{address:x}")),
                        item.banner
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosProfile { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_profile(&image, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel: {}",
                    report
                        .kernel_banner
                        .as_deref()
                        .unwrap_or("<not identified>")
                );
                println!("Profile match: {}", report.profile_match);
                if let Some(source) = report.symbol_source {
                    println!("ISF: {source}");
                }
                if let Some(slide) = report.kaslr_slide {
                    println!("KASLR slide: 0x{slide:x}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosMachineInfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_machine_info(&image, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(machine) = report.machine {
                    println!(
                        "Kernel version: {}.{}",
                        machine.major_version, machine.minor_version
                    );
                    println!("Memory size: {} bytes", machine.memory_size_bytes);
                    println!("Maximum CPUs: {}", machine.max_cpus);
                    println!("Physical CPUs: {}", machine.physical_cpus);
                    println!("Logical CPUs: {}", machine.logical_cpus);
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosBootArgs { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_boot_args(&image, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(command_line) = report.command_line {
                    println!("Command line: {command_line}");
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosCalendar {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_calendar(&image, max_results);
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Events: {}", report.events.len());
                println!("Image offset         Description | Location");
                for event in report.events {
                    println!(
                        "0x{:016x} {} | {}",
                        event.image_offset, event.description, event.location
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosContacts {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_contacts(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Contacts: {}; processes: {}",
                    report.contacts.len(),
                    report.processes.len()
                );
                for contact in &report.contacts {
                    println!(
                        "PID {} {} 0x{:x} {}",
                        contact.pid, contact.process_name, contact.virtual_address, contact.contact
                    );
                }
                for process in &report.processes {
                    if let Some(diagnostic) = &process.diagnostic {
                        println!(
                            "PID {} {} [{}]: {}",
                            process.pid, process.process_name, process.status, diagnostic
                        );
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosCompressedSwap {
            image,
            output_dir,
            max_pages,
            max_output_bytes,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                dump_macos_compressed_swap(&image, &output_dir, max_pages, max_output_bytes, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Pages written: {}  bytes written: {}",
                    report.pages_written, report.bytes_written
                );
                println!(
                    "Segments scanned: {}  slots scanned: {}",
                    report.segments_scanned, report.slots_scanned
                );
                println!(
                    "Compressor bytes used: {}",
                    report
                        .compressor_bytes_used
                        .map_or_else(|| "unavailable".into(), |v| v.to_string())
                );
                println!("Output directory: {}", output_dir.display());
                for page in report.pages {
                    println!(
                        "{}  {} bytes  SHA-256 {}",
                        page.output_path.display(),
                        page.compressed_size,
                        page.sha256
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosKeychain {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_keychain(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!(
                    "Status: {}; candidate buffers: {}; securityd processes: {}",
                    report.status,
                    report.keys.len(),
                    report.processes.len()
                );
                for key in &report.keys {
                    println!(
                        "PID {} {} record=0x{:x} key=0x{:x} {}",
                        key.pid,
                        key.process_name,
                        key.map_virtual_address,
                        key.key_virtual_address,
                        key.key_hex
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosNotes {
            image,
            pid,
            output_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = dump_macos_notes(&image, pid, &output_directory, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!(
                    "Status: {}; Notes processes: {}; extracted files: {}",
                    report.status,
                    report.notes_processes,
                    report.dumps.len()
                );
                for dump in &report.dumps {
                    println!(
                        "PID {} {} 0x{:x} {} bytes {} {}",
                        dump.pid,
                        dump.process_name,
                        dump.virtual_address,
                        dump.bytes_written,
                        dump.status,
                        dump.output_path.display()
                    );
                    if let Some(diagnostic) = &dump.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosAdium {
            image,
            pid,
            output_directory,
            wide,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                dump_macos_adium_messages(&image, pid, &output_directory, wide, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!(
                    "Status: {}; Adium processes: {}; message files: {}",
                    report.status,
                    report.adium_processes,
                    report.dumps.len()
                );
                for dump in &report.dumps {
                    println!(
                        "PID {} {} 0x{:x} {} bytes {} {}",
                        dump.pid,
                        dump.process_name,
                        dump.virtual_address,
                        dump.bytes_written,
                        dump.status,
                        dump.output_path.display()
                    );
                    if let Some(diagnostic) = &dump.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosProcessEnvironment {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_process_environment(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!("Processes: {}", report.process_count);
                println!(
                    "Environment variables: {}",
                    report.environment_variable_count
                );
                println!("Unavailable: {}", report.unavailable_count);
                for process in report.processes {
                    println!("PID {} {} [{}]", process.pid, process.name, process.status);
                    for variable in process.environment_variables {
                        println!("  {}={}", variable.name, variable.value);
                    }
                    if let Some(limitation) = process.limitation {
                        println!("  Limitation: {limitation}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosMemoryRegions {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_memory_regions(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!("Processes: {}", report.process_count);
                println!("Regions: {}", report.region_count);
                println!("Partial processes: {}", report.partial_count);
                for process in report.processes {
                    println!("PID {} {} [{}]", process.pid, process.name, process.status);
                    for region in process.regions {
                        println!(
                            "  0x{:x}-0x{:x} {} max={} offset=0x{:x} shared={} sub_map={}",
                            region.start,
                            region.end,
                            region.protection_text,
                            region.max_protection_text,
                            region.object_offset,
                            region.shared,
                            region.sub_map
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosMalfind {
            image,
            pid,
            max_results,
            dump_directory,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_malfind_with_dump(
                &image,
                pid,
                max_results,
                None,
                dump_directory.as_deref(),
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!("Processes: {}", report.process_count);
                println!("Candidates: {}", report.candidate_count);
                if report.dump_requested {
                    println!(
                        "Dumps: {} complete, {} unavailable",
                        report.dump_count, report.dump_errors
                    );
                }
                for candidate in report.candidates {
                    println!(
                        "PID {} {} 0x{:x}-0x{:x} {} [{} / {} / {}]",
                        candidate.process_id,
                        candidate.process_name,
                        candidate.start,
                        candidate.end,
                        candidate.protection,
                        candidate.classification,
                        candidate.backing_status,
                        candidate.sample_status
                    );
                    if let Some(path) = candidate.backing_path {
                        println!("  Backing path: {path}");
                    }
                    if let Some(sample) = candidate.sample_hex {
                        println!("  {sample}");
                    }
                    for instruction in candidate.disassembly {
                        println!("  {instruction}");
                    }
                    if let Some(dump) = candidate.dump {
                        println!(
                            "  Dump: {} status={} bytes={} sha256={}",
                            dump.output_path.display(),
                            dump.status,
                            dump.bytes_written,
                            dump.sha256.as_deref().unwrap_or("unavailable")
                        );
                        if let Some(diagnostic) = dump.diagnostic {
                            println!("  Dump diagnostic: {diagnostic}");
                        }
                    }
                    if let Some(diagnostic) = candidate.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDumpMap {
            image,
            pid,
            map_start,
            output,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let map_start = parse_file_offset(&map_start)?;
            let report = dump_macos_memory_map(&image, pid, map_start, &output, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "PID: {} {}",
                    report.pid,
                    report.process_name.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Map: 0x{:x}-0x{:x}",
                    report.start,
                    report.end.unwrap_or(report.start)
                );
                println!("Bytes written: {}", report.bytes_written);
                println!(
                    "SHA-256: {}",
                    report.sha256.as_deref().unwrap_or("unavailable")
                );
                println!("Output: {}", report.destination.display());
                for (start, end) in report.missing_ranges {
                    println!("Missing: 0x{start:x}-0x{end:x} (zero-filled)");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDumpFile {
            image,
            vnode_address,
            output,
            max_bytes,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let vnode_address = parse_file_offset(&vnode_address)?;
            let report = dump_macos_file(&image, vnode_address, &output, max_bytes, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Vnode: 0x{:016x} {}",
                    report.vnode_address,
                    report.file_path.as_deref().unwrap_or("<path unavailable>")
                );
                println!(
                    "File size: {}  recovered: {}  cached pages: {}",
                    report.file_size, report.bytes_recovered, report.cached_pages
                );
                println!("SHA-256: {}", report.sha256);
                println!("Output: {}", report.output_path.display());
                for (start, end) in report.missing_ranges {
                    println!("Missing: 0x{start:x}-0x{end:x}");
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosRecoverFilesystem {
            image,
            output_dir,
            max_files,
            max_file_bytes,
            max_total_bytes,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = recover_macos_filesystem(
                &image,
                &output_dir,
                max_files,
                max_file_bytes,
                max_total_bytes,
                None,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Vnodes: {}  directories: {}  files: {}  bytes: {}",
                    report.vnodes_seen,
                    report.directories_created,
                    report.files_recovered,
                    report.bytes_recovered
                );
                for file in report.files {
                    println!(
                        "{} {} bytes={} status={} sha256={}",
                        file.output_path.display(),
                        file.source_path,
                        file.bytes_recovered,
                        file.status,
                        file.sha256
                    );
                    for (start, end) in file.missing_ranges {
                        println!("  missing 0x{start:x}-0x{end:x}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosStrings {
            image,
            pid,
            min_chars,
            max_results,
            encoding,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let (ascii, utf16le) = encoding.string_flags();
            let report = scan_macos_strings(
                &image,
                pid,
                min_chars.clamp(2, 1024),
                max_results,
                ascii,
                utf16le,
                None,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!(
                    "Strings scanned: {}; process-attributed: {}; rows: {}",
                    report.scanned_string_count, report.attributed_string_count, report.row_count
                );
                for row in &report.rows {
                    println!(
                        "file=0x{:x} physical={} pid={} module={} virtual={} {:?} {}",
                        row.file_offset,
                        row.physical_address
                            .map_or_else(|| "unknown".into(), |value| format!("0x{value:x}")),
                        row.process_id
                            .map_or_else(|| "unmapped".into(), |value| value.to_string()),
                        row.kernel_module.as_deref().unwrap_or("-"),
                        row.virtual_address
                            .map_or_else(|| "unknown".into(), |value| format!("0x{value:x}")),
                        row.encoding,
                        row.text
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDyldMaps {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_dyld_maps(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!("Processes: {}", report.process_count);
                println!("Loaded images: {}", report.image_count);
                println!("Partial processes: {}", report.partial_count);
                for process in report.processes {
                    println!("PID {} {} [{}]", process.pid, process.name, process.status);
                    for module in process.images {
                        println!(
                            "  0x{:x} {}",
                            module.image_load_address,
                            module
                                .image_file_path
                                .as_deref()
                                .unwrap_or("<path unavailable>")
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosApiHooks {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_api_hooks(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Processes: {}", report.process_count);
                println!("Images scanned: {}", report.images_scanned);
                println!("Import slots scanned: {}", report.import_slots_scanned);
                println!("Hooks found: {}", report.hooks_found);
                for entry in report.entries {
                    println!(
                        "PID {} {} {} {} slot=0x{:x} target={} pointer_hooked={:?} api_hooked={:?} redirect={}",
                        entry.pid,
                        entry.process_name,
                        entry.image_path,
                        entry.symbol,
                        entry.import_slot,
                        entry
                            .target_address
                            .map_or_else(|| "unknown".into(), |value| format!("0x{value:x}")),
                        entry.pointer_hooked,
                        entry.api_hooked,
                        entry.hook_type.as_deref().unwrap_or("-")
                    );
                    if let Some(diagnostic) = entry.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosLdrModules {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_ldrmodules(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Processes: {}", report.process_count);
                println!("Mach-O mapping rows: {}", report.row_count);
                for process in report.processes {
                    println!("PID {} {} [{}]", process.pid, process.name, process.status);
                    for row in process.rows {
                        println!(
                            "  0x{:x} vm_map={} dyld={} {}",
                            row.start,
                            row.in_vm_map,
                            row.in_dyld,
                            row.image_file_path
                                .as_deref()
                                .unwrap_or("<path unavailable>")
                        );
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosNetwork {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_network_filtered(&image, pid, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                println!(
                    "Connections: {} (TCP {}, UDP {}, RAW {}, UNIX {}); socket descriptors: {}",
                    report.connection_count,
                    report.tcp_count,
                    report.udp_count,
                    report.raw_count,
                    report.unix_count,
                    report.socket_descriptor_count
                );
                for connection in report.connections {
                    println!(
                        "0x{:x} {} {}:{} -> {}:{} {}{}",
                        connection.kernel_virtual_address,
                        connection.protocol,
                        connection.local_address,
                        connection.local_port,
                        connection.remote_address,
                        connection.remote_port,
                        connection.state,
                        connection
                            .owners
                            .first()
                            .map(|owner| format!(
                                " {}:{} fd {}",
                                owner.process_name, owner.process_id, owner.file_descriptor
                            ))
                            .unwrap_or_default()
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosListRaw {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_list_raw(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Raw control blocks: {}", report.rawcb_count);
                println!("Socket descriptors: {}", report.socket_descriptor_count);
                println!("Matched sockets: {}", report.matched_count);
                println!("Process          PID      FD     Socket address");
                for socket in report.sockets {
                    println!(
                        "{:<16} {:<8} {:<6} 0x{:016x}",
                        socket.process_name,
                        socket.process_id,
                        socket.file_descriptor,
                        socket.socket_address
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosArp {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_arp(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("ARP entries: {}", report.entry_count);
                println!(
                    "Source IP          Dest. IP           Name           Sent      Recv      Time (raw) Exp. (raw)"
                );
                for entry in report.entries {
                    let route = entry.route;
                    println!(
                        "{:<18} {:<18} {:<14} {:<9} {:<9} {} {}",
                        route.destination.as_deref().unwrap_or("?"),
                        route.gateway.as_deref().unwrap_or("?"),
                        route.interface.as_deref().unwrap_or("?"),
                        route
                            .sent_packets
                            .map_or_else(|| "?".to_string(), |value| value.to_string()),
                        route
                            .received_packets
                            .map_or_else(|| "?".to_string(), |value| value.to_string()),
                        route.calendar_time,
                        route.expires_at
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosRoutes {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_routes(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!(
                    "Routes: {} (declared {:?})",
                    report.route_count, report.declared_route_count
                );
                println!(
                    "Destination        Gateway            Interface     Sent      Received  Flags"
                );
                for route in report.routes {
                    println!(
                        "{:<18} {:<18} {:<13} {:<9} {:<9} 0x{:08x}",
                        route.destination.as_deref().unwrap_or("?"),
                        route.gateway.as_deref().unwrap_or("?"),
                        route.interface.as_deref().unwrap_or("?"),
                        route
                            .sent_packets
                            .map_or_else(|| "?".to_string(), |value| value.to_string()),
                        route
                            .received_packets
                            .map_or_else(|| "?".to_string(), |value| value.to_string()),
                        route.flags
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosDmesg {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_dmesg(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Kernel log lines: {}", report.line_count);
                for line in report.lines {
                    println!("{line}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::MacosIfconfig {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_macos_ifconfig(&image, max_results, None)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(banner) = report.kernel_banner {
                    println!("Kernel: {banner}");
                }
                if let Some(source) = report.symbol_source {
                    println!("Symbols: {source}");
                }
                println!("Interfaces: {}", report.interface_count);
                for interface in report.interfaces {
                    let mac = interface.mac_address.as_deref().unwrap_or("unavailable");
                    println!(
                        "{}{} MAC={} promiscuous={}",
                        interface.name, interface.unit, mac, interface.promiscuous
                    );
                    for address in interface.addresses {
                        if let Some(address) = address.address {
                            println!("  {address}");
                        }
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcessMemory {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_process_memory(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(pid) = report.pid_filter {
                    println!("PID filter: {pid}");
                }
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                for process in report.processes {
                    println!(
                        "PID {} ({}) status={}",
                        process.pid, process.comm, process.status
                    );
                    if let Some(command_line) = process.command_line {
                        println!("  Arguments: {command_line}");
                    }
                    for variable in process.environment {
                        println!("  Environment: {variable}");
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPsAux {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_psaux(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(pid) = report.pid_filter {
                    println!("PID filter: {pid}");
                }
                if let Some(release) = report.kernel_release {
                    println!("Kernel: {release}");
                }
                for process in report.processes {
                    println!(
                        "PID {} PPID {} COMM {} ARGS {} [{}]",
                        process.pid,
                        process
                            .ppid
                            .map_or_else(|| "?".into(), |pid| pid.to_string()),
                        process.comm,
                        process.arguments.as_deref().unwrap_or("<unavailable>"),
                        process.status
                    );
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcessHollow {
            image,
            base,
            known_good,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let base_address = parse_file_offset(&base)?;
            let report =
                scan_linux_process_hollow(&image, base_address, known_good, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Known-good ELF: {}", report.known_good_path);
                println!("Base address: 0x{:x}", report.base_address);
                println!("Functions compared: {}", report.functions_checked);
                println!("Mismatches: {}", report.mismatch_count);
                println!("Unavailable: {}", report.unavailable_count);
                for finding in report.findings {
                    println!(
                        "PID {} {} 0x{:x} {} bytes [{}]",
                        finding.pid,
                        finding.comm,
                        finding.virtual_address,
                        finding.length,
                        finding.symbol
                    );
                    println!(
                        "  memory={} known-good={}",
                        finding.memory_preview_hex, finding.known_good_preview_hex
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxDynamicEnv {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_dynamic_environment(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Variables: {}", report.variable_count);
                for process in report.processes {
                    println!(
                        "PID {} ({}) status={}",
                        process.pid, process.comm, process.status
                    );
                    for variable in process.variables {
                        println!("  {}={}", variable.name, variable.value);
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxEnvars {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_envars(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Variables: {}", report.entry_count);
                for entry in report.entries {
                    println!(
                        "PID {} PPID {} COMM {} KEY {} VALUE {}",
                        entry.pid,
                        entry.ppid.map_or_else(|| "?".into(), |pid| pid.to_string()),
                        entry.comm,
                        entry.key,
                        entry.value
                    );
                }
                for diagnostic in report.process_diagnostics {
                    println!(
                        "PID {} ({}) [{}]: {}",
                        diagnostic.pid, diagnostic.comm, diagnostic.status, diagnostic.diagnostic
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxBashEnv {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_bash_environment(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Variables: {}", report.variable_count);
                for process in report.processes {
                    println!(
                        "PID {} ({}) status={}",
                        process.pid, process.comm, process.status
                    );
                    for variable in process.variables {
                        println!("  {}={}", variable.name, variable.value);
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPsEnv {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_psenv(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for process in report.processes {
                    println!(
                        "{} PID {} Environment: {} [{}]",
                        process.comm, process.pid, process.environment, process.status
                    );
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcessSpoofing {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_process_spoofing(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Process leaders: {} ({} incomplete, {} spoofing candidates)",
                    report.process_count, report.incomplete_count, report.suspicious_count
                );
                for finding in report.findings {
                    println!(
                        "PID {} comm={} exe={} argv0={} cmdline_mismatch={} comm_mismatch={} deleted={} status={}",
                        finding.pid,
                        finding.comm,
                        finding.executable_path.as_deref().unwrap_or("unknown"),
                        finding.cmdline_basename.as_deref().unwrap_or("unknown"),
                        finding
                            .cmdline_spoofed
                            .map_or_else(|| "unknown".into(), |v| v.to_string()),
                        finding
                            .comm_spoofed
                            .map_or_else(|| "unknown".into(), |v| v.to_string()),
                        finding
                            .executable_deleted
                            .map_or_else(|| "unknown".into(), |v| v.to_string()),
                        finding.status
                    );
                    if let Some(diagnostic) = finding.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxBashHistory {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_bash_history(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                for process in report.processes {
                    println!(
                        "PID {} ({}) status={}",
                        process.pid, process.comm, process.status
                    );
                    for entry in process.entries {
                        println!("  {}  {}", entry.timestamp_unix_seconds, entry.command);
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxDmesg { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_dmesg(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                for record in report.records {
                    let caller = record.caller.as_deref().unwrap_or("N/A");
                    println!(
                        "{} {} {} {} {}",
                        record.facility, record.level, record.timestamp, caller, record.line
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxSlabInfo {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_slabinfo(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("SLAB caches: {}", report.cache_count);
                for cache in report.caches {
                    println!(
                        "{}: active={}/{} objects size={} objects/slab={} slabs={}/{}",
                        cache.name,
                        cache.active_objects,
                        cache.total_objects,
                        cache.object_size,
                        cache.objects_per_slab,
                        cache.active_slabs,
                        cache.total_slabs
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxMountCache {
            image,
            max_results,
            unallocated,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_mount_cache(&image, max_results, unallocated)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(profile) = report.profile_source {
                    println!("Profile: {profile}");
                }
                println!(
                    "Mount objects: {} (allocated {}, unallocated {})",
                    report.mount_count, report.allocated_count, report.unallocated_count
                );
                for entry in report.entries {
                    println!(
                        "{} {} mnt_id={:?} parent_id={:?} ns={:?} ns_id={:?} pids={:?} dev={:?}:{:?} source={} fs={} id={} ro={:?} mnt_opts={:?} fields={:?} sb_opts={:?} flags={:?} sb_flags={:?} [{}]",
                        entry.mount_address,
                        entry.path.as_deref().unwrap_or("<unknown path>"),
                        entry.mount_id,
                        entry.parent_mount_id,
                        entry.mount_namespace_address,
                        entry.mount_namespace_id,
                        entry.namespace_process_ids,
                        entry.device_major,
                        entry.device_minor,
                        entry.device_name.as_deref().unwrap_or("<unknown>"),
                        entry.filesystem_type.as_deref().unwrap_or("<unknown>"),
                        entry.filesystem_id.as_deref().unwrap_or("<unknown>"),
                        entry.read_only,
                        entry.mount_options,
                        entry.propagation_fields,
                        entry.superblock_options,
                        entry.flags,
                        entry.superblock_flags,
                        entry.allocation
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxTmpfs {
            image,
            destination,
            superblock,
            max_files,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_tmpfs(&image, destination.as_deref(), superblock, max_files)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for mount in &report.mounts {
                    println!(
                        "{} {} mount=0x{:x} superblock={} dev={}",
                        mount.index,
                        mount.mount_path.as_deref().unwrap_or("<unknown path>"),
                        mount.mount_address,
                        mount
                            .superblock_address
                            .map(|address| format!("0x{address:x}"))
                            .unwrap_or_else(|| "<unknown>".into()),
                        mount.device_name.as_deref().unwrap_or("<unknown>")
                    );
                }
                if let Some(archive) = report.archive {
                    println!("Archive: {}", archive.output_path.display());
                    println!("Recovered files: {}", archive.recovered_file_count);
                    println!("Partial files: {}", archive.partial_file_count);
                    println!("Recovered bytes: {}", archive.recovered_bytes);
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxTruecryptPassphrase {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_truecrypt_passphrases(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("TrueCrypt processes: {}", report.process_count);
                println!("Passphrase candidates: {}", report.passphrase_count);
                for process in report.processes {
                    for passphrase in process.passphrases {
                        println!(
                            "PID {} {} at 0x{:x}: {}",
                            passphrase.pid,
                            passphrase.comm,
                            passphrase.signature_address,
                            passphrase.passphrase
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::LinuxDentryCache {
            image,
            max_results,
            unallocated,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_dentry_cache_with_options(&image, max_results, unallocated)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("Dentries: {}", report.entry_count);
                for entry in report.entries {
                    println!(
                        "{} [{}] inode={:?} mode={:?} size={:?}",
                        entry.path.as_deref().unwrap_or("<partial path>"),
                        entry.allocation,
                        entry.inode_number,
                        entry.mode,
                        entry.size_bytes
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxVmaCache {
            image,
            max_results,
            unallocated,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_vma_cache(&image, max_results, unallocated)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("VMAs: {}", report.entry_count);
                for entry in report.entries {
                    println!(
                        "{} pid={:?} {:#x}-{:#x} {} [{}]",
                        entry.process.as_deref().unwrap_or("<unknown>"),
                        entry.pid,
                        entry.start.unwrap_or_default(),
                        entry.end.unwrap_or_default(),
                        entry.path.as_deref().unwrap_or("<anonymous>"),
                        entry.allocation
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxSkBuffCache {
            image,
            output_directory,
            max_results,
            unallocated,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                scan_linux_sk_buff_cache(&image, &output_directory, max_results, unallocated)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Packets written: {} ({} bytes)",
                    report.packet_count, report.bytes_written
                );
                for packet in report.packets {
                    println!(
                        "skb={:#x} len={} [{}] {} {:?}",
                        packet.skb_address,
                        packet.packet_length,
                        packet.allocation,
                        packet.status,
                        packet.output_path
                    );
                    if let Some(diagnostic) = packet.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPacketQueues {
            image,
            output_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_pkt_queues(&image, &output_directory, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Queues: {}, packets: {}, bytes: {}",
                    report.queue_count, report.packet_count, report.bytes_written
                );
                for queue in report.queues {
                    println!(
                        "{} pid={} fd={} socket={:#x} packets={} bytes={} {} {:?}",
                        queue.direction,
                        queue.pid,
                        queue.fd,
                        queue.socket_address,
                        queue.packet_count,
                        queue.bytes_written,
                        queue.status,
                        queue.output_path
                    );
                    if let Some(diagnostic) = queue.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxBashHash {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_bash_hash(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for process in report.processes {
                    println!(
                        "PID {} ({}) status={}",
                        process.pid, process.comm, process.status
                    );
                    for entry in process.entries {
                        println!(
                            "  {} -> {} (hits={}, flags={})",
                            entry.command, entry.path, entry.times_found, entry.flags
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
            }
        }
        Command::ReadProcessMemory {
            image,
            pid,
            address,
            length,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let virtual_address = parse_file_offset(&address)?;
            let result = read_process_memory(&image, pid, virtual_address, length)?;
            if json {
                emit(&result, true)?;
            } else {
                println!("Status: {}", result.status);
                println!("PID: {}", result.pid);
                if let Some(name) = result.process_name {
                    println!("Process: {name}");
                }
                println!("Virtual address: 0x{:x}", result.virtual_address);
                println!("Bytes read: {}", result.bytes_read);
                if let Some(hex) = result.data_hex {
                    println!("Hex: {hex}");
                }
                if let Some(ascii) = result.printable_ascii {
                    println!("ASCII: {ascii}");
                }
                if let Some(diagnostic) = result.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::LinuxMemoryRegions {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_memory_regions(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Active task list: status={} count={}",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                println!(
                    "PID      Process              Start              End                Perms  Shared  File offset        Path"
                );
                for process in report.processes {
                    for region in process.regions {
                        println!(
                            "{:<8} {:<20} 0x{:016x} 0x{:016x} {:<6} {:<6} 0x{:016x} {}",
                            process.pid,
                            process.comm,
                            region.start,
                            region.end,
                            region.permissions,
                            if region.shared { "yes" } else { "no" },
                            region.file_offset,
                            region.file_path.as_deref().unwrap_or("")
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxMaps {
            image,
            pid,
            addresses,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let addresses = addresses
                .iter()
                .map(|address| parse_file_offset(address))
                .collect::<Result<Vec<_>>>()?;
            let report = scan_linux_maps(&image, pid, &addresses, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for mapping in report.mappings {
                    println!(
                        "PID {} {} 0x{:x}-0x{:x} flags=0x{:x} pgoff=0x{:x} {} {}",
                        mapping.pid,
                        mapping.process,
                        mapping.start,
                        mapping.end,
                        mapping.flags,
                        mapping.page_offset,
                        mapping.path.as_deref().unwrap_or("[anonymous]"),
                        mapping.permissions
                    );
                }
                for diagnostic in report.process_diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcMaps {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_proc_maps(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("Traversal: forced legacy VMA linked list");
                println!("Processes: {}", report.processes.len());
                println!("Regions: {}", report.total_regions);
                for process in report.processes {
                    println!(
                        "PID {} ({}) [{}]",
                        process.pid, process.comm, process.status
                    );
                    for region in process.regions {
                        println!(
                            "  0x{:x}-0x{:x} {} {}",
                            region.start,
                            region.end,
                            region.permissions,
                            region.file_path.as_deref().unwrap_or("")
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcMapsRb {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_proc_maps_rb(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("Traversal: forced VMA red-black tree");
                println!("Processes: {}", report.processes.len());
                println!("Regions: {}", report.total_regions);
                for process in report.processes {
                    println!(
                        "PID {} ({}) [{}]",
                        process.pid, process.comm, process.status
                    );
                    for region in process.regions {
                        println!(
                            "  0x{:x}-0x{:x} {} {}",
                            region.start,
                            region.end,
                            region.permissions,
                            region.file_path.as_deref().unwrap_or("")
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxLibraryDump {
            image,
            output_directory,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_librarydump(&image, output_directory, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "ELF images exported: {} ({} bytes)",
                    report.file_count, report.bytes_written
                );
                for file in report.files {
                    println!(
                        "PID {} {} 0x{:x}-0x{:x} {} -> {} [{}]",
                        file.pid,
                        file.comm,
                        file.start,
                        file.end,
                        file.mapped_path.as_deref().unwrap_or("<anonymous>"),
                        file.destination.display(),
                        file.status
                    );
                    if let Some(diagnostic) = file.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcDump {
            image,
            output_directory,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_procdump(&image, output_directory, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Process executable images recovered: {}", report.file_count);
                println!("Bytes written: {}", report.bytes_written);
                for file in report.files {
                    println!(
                        "PID {} {} -> {} [{}]",
                        file.pid,
                        file.comm,
                        file.destination.display(),
                        file.status
                    );
                    if let Some(diagnostic) = file.diagnostic {
                        println!("  Detail: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxListRaw {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_list_raw(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Packet sockets: {}", report.packet_socket_count);
                println!("Process descriptor owners: {}", report.owner_count);
                for socket in report.sockets {
                    println!(
                        "Socket 0x{:x} inode {} [{}]",
                        socket.socket_address, socket.inode_number, socket.owner_status
                    );
                    for owner in socket.owners {
                        println!("  {} PID {} FD {}", owner.comm, owner.pid, owner.fd);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::LinuxDumpMap {
            image,
            pid,
            start,
            output,
            json,
        } => {
            let start = parse_file_offset(&start)?;
            let image = MemoryImage::open(image)?;
            let report = dump_linux_memory_map(&image, pid, start, output)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("PID: {}", report.pid);
                println!(
                    "VMA: 0x{:x}-{}",
                    report.start,
                    report
                        .end
                        .map_or_else(|| "unknown".into(), |end| format!("0x{end:x}"))
                );
                println!("Bytes written: {}", report.bytes_written);
                println!(
                    "Missing ranges zero-filled: {}",
                    report.missing_ranges.len()
                );
                println!("Destination: {}", report.destination.display());
                if let Some(sha256) = report.sha256 {
                    println!("SHA-256: {sha256}");
                }
                if let Some(diagnostic) = report.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxDumpMaps {
            image,
            pid,
            output_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = dump_linux_process_maps(&image, pid, output_directory, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "PID: {} ({})",
                    report.pid,
                    report.comm.as_deref().unwrap_or("unknown")
                );
                println!("VMAs recovered: {}", report.vma_count);
                println!("Complete: {}", report.complete_count);
                println!("Partial with missing pages: {}", report.partial_count);
                println!("Failed: {}", report.failed_count);
                println!("Results: {}", report.dumps.len());
                for dump in report.dumps {
                    println!(
                        "  0x{:x}-{} [{}] {} bytes -> {} ({} missing ranges)",
                        dump.start,
                        dump.end
                            .map_or_else(|| "unknown".into(), |end| format!("0x{end:x}")),
                        dump.status,
                        dump.bytes_written,
                        dump.destination.display(),
                        dump.missing_ranges.len()
                    );
                    if let Some(diagnostic) = dump.diagnostic {
                        println!("    Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxMemmap {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_memmap(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("Processes: {}", report.process_count);
                println!(
                    "Mappings: {} (mapped={}, captured={}, unmapped={})",
                    report.mapping_count,
                    report.mapped_count,
                    report.captured_count,
                    report.unmapped_count
                );
                for process in report.processes {
                    for mapping in process.mappings {
                        println!(
                            "PID={} {} VA=0x{:x} PA={} page_size={} state={} perms={}",
                            mapping.pid,
                            mapping.comm,
                            mapping.virtual_address,
                            mapping.physical_address.map_or_else(
                                || "unmapped".into(),
                                |address| format!("0x{address:x}")
                            ),
                            mapping.page_size,
                            mapping.mapping_status,
                            mapping.permissions
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxVmaRegexScan {
            image,
            pattern,
            pid,
            max_size,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report =
                scan_linux_vma_regex(&image, &tasks, pid, &pattern, max_size, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Matches: {}", report.hit_count);
                for process in report.processes {
                    for hit in process.hits {
                        println!(
                            "PID {} ({}) 0x{:x}: {}",
                            process.pid, process.comm, hit.virtual_address, hit.text
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxVmaYaraScan {
            image,
            rule_file,
            pid,
            max_results,
            overlap,
            timeout_ms,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let source = std::fs::read_to_string(&rule_file)?;
            let report = scan_linux_vma_yara(
                &image,
                &tasks,
                pid,
                &source,
                max_results,
                overlap,
                timeout_ms,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Rules: {}", report.rule_count);
                println!("Matches: {}", report.hit_count);
                for process in report.processes {
                    for hit in process.hits {
                        println!(
                            "PID {} ({}) rule={} namespace={} pattern={} VA=0x{:x} length={}",
                            process.pid,
                            process.comm,
                            hit.rule,
                            hit.namespace,
                            hit.pattern,
                            hit.virtual_address,
                            hit.match_length
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxLibraryList {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_library_list(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Libraries recovered: {}", report.library_count);
                for process in report.processes {
                    for library in process.libraries {
                        println!(
                            "PID {} ({}) load=0x{:x} link_map=0x{:x} {}",
                            process.pid,
                            process.comm,
                            library.load_address,
                            library.link_map_address,
                            library.path
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPltHook {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_plthook(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("PLT relocations checked: {}", report.relocations_checked);
                println!("Review candidates: {}", report.hook_count);
                for process in report.processes {
                    for hook in process.hooks {
                        println!(
                            "PID {} {} {}!{} slot=0x{:x} target={} ({})",
                            hook.pid,
                            hook.comm,
                            hook.module_path,
                            hook.symbol,
                            hook.relocation_address,
                            hook.target_address
                                .map(|address| format!("0x{address:x}"))
                                .unwrap_or_else(|| "unreadable".into()),
                            hook.status
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxApiHooks {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_apihooks(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("PLT targets checked: {}", report.relocation_targets_checked);
                println!("API hook leads: {}", report.hook_count);
                for process in report.processes {
                    for hook in process.api_hooks {
                        println!(
                            "PID {} {} {}!{} at 0x{:x}: {} -> 0x{:x} ({})",
                            hook.pid,
                            hook.comm,
                            hook.hook_vma,
                            hook.symbol,
                            hook.hooked_address,
                            hook.hook_type,
                            hook.hook_address,
                            hook.hook_library
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxLdrModules {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_ldrmodules(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Profile: {}",
                    report.profile_source.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Active task list: {} ({})",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".into(), |count| count.to_string())
                );
                println!(
                    "Rows: {} (VMA-only {}, loader-only {})",
                    report.row_count, report.vma_only_count, report.loader_only_count
                );
                for process in report.processes {
                    for row in process.rows {
                        println!(
                            "PID {} ({}) load=0x{:x} VMA={} loader={} {} {}",
                            row.pid,
                            row.comm,
                            row.load_address,
                            row.in_vma_view,
                            row.in_loader_view,
                            row.view_state,
                            row.path
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPtrace {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_ptrace(&image, &tasks, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Ptrace relationships: {}", report.records.len());
                for record in report.records {
                    println!(
                        "process={} tgid={} tid={} tracer={:?} tracee={:?} flags={} raw={:?}",
                        record.process,
                        record.tgid,
                        record.tid,
                        record.tracer_tid,
                        record.tracee_tid,
                        record.flags.as_deref().unwrap_or("not_applicable"),
                        record.flags_raw
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPidHashTable {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_pidhashtable(&image, &tasks, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Implementation: {}", report.implementation);
                println!("PID table tasks: {}", report.candidate_count);
                for task in report.tasks {
                    println!(
                        "offset=0x{:x} PID={} TID={} PPID={:?} LEADER={:?} COMM={} active={:?}",
                        task.task_address,
                        task.pid,
                        task.tid,
                        task.parent_pid,
                        task.group_leader_address,
                        task.comm,
                        task.active_list_member
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPsxView {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_psxview(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Candidate scan: {}", report.candidate_scan_status);
                println!("Active task list: {}", report.active_list_status);
                println!("PID namespace table: {}", report.pid_table_status);
                println!(
                    "task_struct cache: {} (available: {})",
                    report.task_cache_status, report.task_cache_available
                );
                println!("Parent-pointer view: {}", report.parent_pointer_view_status);
                println!("Thread-leader view: {}", report.thread_leader_view_status);
                println!(
                    "Scheduler-pointer psscan: {} ({} candidates)",
                    report.psscan_view_status, report.psscan_count
                );
                println!("Cross-view rows: {}", report.row_count);
                println!(
                    "Candidates absent from enumeration views: {}",
                    report.candidate_absent_from_enumeration_views
                );
                for row in report.rows {
                    println!(
                        "PID={:?} TGID={:?} COMM={:?} task={} candidate={} active={:?} pid_table={:?} init_pid_idr={:?} task_cache={:?} psscan={:?} parents={:?} leader={:?} state={}",
                        row.pid,
                        row.tgid,
                        row.comm,
                        row.task_address.map_or_else(
                            || "unknown".to_string(),
                            |address| format!("0x{address:x}")
                        ),
                        row.task_scan_candidate,
                        row.active_task_list_member,
                        row.pid_table_member,
                        row.init_pid_namespace_idr_member,
                        row.task_struct_cache_member,
                        row.scheduler_pointer_scan_member,
                        row.parent_pointer_view_member,
                        row.thread_leader_view_member,
                        row.view_state
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckCreds {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_check_credentials(&image, &tasks, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Shared credential groups: {}",
                    report.shared_credential_count
                );
                for group in report.shared_credential_groups {
                    println!("cred=0x{:x}", group.credential_address);
                    for task in group.tasks {
                        println!("  PID {} TID {} {}", task.tgid, task.pid, task.comm);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxMalfind {
            image,
            pid,
            max_results,
            dump_directory,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_malfind_with_dump(
                &image,
                &tasks,
                pid,
                max_results,
                dump_directory.as_deref(),
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Findings: {}", report.finding_count);
                if report.dump_requested {
                    println!(
                        "Dumps: {} complete, {} partial, {} failed",
                        report.dump_count, report.dump_partial_count, report.dump_failures
                    );
                }
                for finding in report.findings {
                    println!(
                        "PID {} ({}) 0x{:x}-0x{:x} {} evidence={} suspicious=0x{:x}+0x{:x}",
                        finding.pid,
                        finding.process,
                        finding.start,
                        finding.end,
                        finding.protection,
                        finding.evidence,
                        finding.suspicious_address,
                        finding.suspicious_size
                    );
                    if let Some(preview) = finding.preview_hex {
                        println!("  preview: {preview}");
                    }
                    for instruction in finding.disassembly {
                        println!("  {instruction}");
                    }
                    if let Some(dump) = finding.dump {
                        println!(
                            "  dump: {} status={} bytes={} sha256={}",
                            dump.destination.display(),
                            dump.status,
                            dump.bytes_written,
                            dump.sha256.as_deref().unwrap_or("unavailable")
                        );
                        if let Some(diagnostic) = dump.diagnostic {
                            println!("  dump diagnostic: {diagnostic}");
                        }
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckIdt { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_idt(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "IDT type: {}",
                    report.idt_type.as_deref().unwrap_or("unavailable")
                );
                println!("Entries checked: {}", report.entry_count);
                println!(
                    "Module-attributed handlers: {} ({})",
                    report.module_attributed_handler_count, report.module_scan_status
                );
                println!(
                    "Module symbols: {} ({})",
                    report.module_symbol_handler_count, report.module_symbol_status
                );
                for entry in report.entries {
                    println!(
                        "vector={} handler=0x{:x} resolution={} symbol={} source={} module={} offset={}",
                        entry.index,
                        entry.handler_address,
                        entry.resolution,
                        entry.symbol_name.as_deref().unwrap_or("unknown"),
                        entry.symbol_source.unwrap_or("unresolved"),
                        entry.handler_module.as_deref().unwrap_or("unknown"),
                        entry.module_offset.map_or_else(
                            || "unknown".to_string(),
                            |offset| format!("0x{offset:x}")
                        )
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckSyscall { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_syscall(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Syscall handlers: {}", report.syscall_count);
                println!(
                    "Module-attributed handlers: {}",
                    report.module_attributed_handler_count
                );
                println!("Module scan status: {}", report.module_scan_status);
                println!(
                    "Module symbol handlers: {} ({})",
                    report.module_symbol_handler_count, report.module_symbol_scan_status
                );
                for table in report.tables {
                    println!(
                        "{} ABI={} address=0x{:x} entries={}",
                        table.table_name, table.abi, table.runtime_address, table.syscall_count
                    );
                    for handler in table.handlers {
                        println!(
                            "  [{}] {} 0x{:x} {}{}",
                            handler.index,
                            handler
                                .syscall_name
                                .as_deref()
                                .unwrap_or("<unnamed syscall>"),
                            handler.handler_address,
                            handler.handler_symbol.as_deref().unwrap_or("unknown"),
                            handler
                                .handler_module
                                .as_ref()
                                .map(|module| format!(
                                    " module={module} active={:?} offset={:?}",
                                    handler.module_active_list_member, handler.module_offset
                                ))
                                .unwrap_or_default()
                        );
                    }
                    if let Some(diagnostic) = table.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckEvtArm { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_evt_arm(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for finding in report.findings {
                    println!(
                        "{} {} {}",
                        finding.check, finding.status, finding.information
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckSyscallArm { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_syscall_arm(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Syscalls: {} hooked: {}",
                    report.syscall_count, report.hooked_count
                );
                for syscall in report.syscalls {
                    println!(
                        "{} 0x{:08x} {}",
                        syscall.index,
                        syscall.handler_address,
                        syscall.handler_symbol.as_deref().unwrap_or("HOOKED")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckTty {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_tty(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Profile: {}",
                    report.profile_source.as_deref().unwrap_or("unknown")
                );
                println!("TTY drivers: {}", report.driver_count);
                println!("TTYs inspected: {}", report.tty_count);
                println!("Review candidates: {}", report.review_candidate_count);
                println!("Driver            TTY              Callback          Resolution");
                for callback in report.callbacks {
                    println!(
                        "{:<18} {:<17} 0x{:016x} {} {}",
                        callback.driver_name.as_deref().unwrap_or("unknown"),
                        callback.tty_name.as_deref().unwrap_or("unknown"),
                        callback.callback_address,
                        callback.resolution,
                        callback
                            .symbol
                            .as_deref()
                            .or(callback.module.as_deref())
                            .unwrap_or("")
                    );
                    if let Some(diagnostic) = callback.diagnostic {
                        println!("  {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxTracepoints {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_tracepoints(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!("Tracepoints: {}", report.tracepoint_count);
                println!("Attached probes: {}", report.probe_count);
                println!(
                    "Module symbols: {} ({})",
                    report.module_symbol_count, report.module_symbol_status
                );
                for probe in &report.probes {
                    println!(
                        "{} at 0x{:016x}: callback=0x{:016x} symbol={} symbol_source={} priority={} module={} module_base={}",
                        probe.tracepoint_name,
                        probe.tracepoint_address,
                        probe.probe_address,
                        probe.probe_symbol.as_deref().unwrap_or("unknown"),
                        probe.probe_symbol_source.unwrap_or("unresolved"),
                        probe
                            .probe_priority
                            .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                        probe.module_name.as_deref().unwrap_or("unknown"),
                        probe.module_address.map_or_else(
                            || "unknown".to_string(),
                            |value| format!("0x{value:016x}")
                        ),
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxFtrace {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_ftrace(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!("Ftrace operations: {}", report.operation_count);
                println!("Filtered hook addresses: {}", report.hook_count);
                println!(
                    "Module symbols: {} ({})",
                    report.module_symbol_count, report.module_symbol_status
                );
                for operation in &report.operations {
                    println!(
                        "ops=0x{:016x} callback=0x{:016x} symbol={} symbol_source={} module={} flags={:#x} hooks={} filter={}",
                        operation.address,
                        operation.callback_address,
                        operation.callback_symbol.as_deref().unwrap_or("unknown"),
                        operation.callback_symbol_source.unwrap_or("unresolved"),
                        operation.module_name.as_deref().unwrap_or("unknown"),
                        operation.flags,
                        operation.hooked_addresses.len(),
                        operation.filter_status,
                    );
                    for address in &operation.hooked_addresses {
                        println!("  hook=0x{address:016x}");
                    }
                    if !operation.hooked_symbols.is_empty() {
                        println!(
                            "  resolved hook symbols: {}",
                            operation.hooked_symbols.join(", ")
                        );
                    }
                    if let Some(diagnostic) = &operation.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPerfEvents {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_perf_events(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!("Tasks checked: {}", report.task_count);
                println!("Perf events: {}", report.event_count);
                for event in &report.events {
                    println!(
                        "PID {} {} event={} program={} full_name={} address={}",
                        event.pid,
                        event.task_name,
                        event.event_name.as_deref().unwrap_or("unknown"),
                        event.program_name.as_deref().unwrap_or("unknown"),
                        event.full_program_name.as_deref().unwrap_or("unknown"),
                        event.program_address.map_or_else(
                            || "unknown".to_string(),
                            |address| format!("0x{address:016x}")
                        ),
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxEbpf {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_ebpf(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!("Programs: {}", report.program_count);
                println!("XArray nodes: {}", report.xarray_node_count);
                for program in &report.programs {
                    println!(
                        "0x{:016x} name={} tag={} type={}",
                        program.address,
                        program.name.as_deref().unwrap_or("unknown"),
                        program.tag.as_deref().unwrap_or("unknown"),
                        program.program_type.as_deref().unwrap_or_else(|| program
                            .program_type_value
                            .map_or("unknown", |_| "unresolved")),
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckAfinfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_afinfo(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Operations checked: {}", report.operations_checked);
                println!("Unresolved handlers: {}", report.unresolved_handler_count);
                println!(
                    "Module-attributed handlers: {} ({})",
                    report.module_attributed_handler_count, report.module_scan_status
                );
                println!(
                    "Module symbols: {} ({})",
                    report.module_symbol_handler_count, report.module_symbol_status
                );
                for operation in report.operations {
                    println!(
                        "{} at 0x{:x}: {}",
                        operation.symbol, operation.runtime_address, operation.status
                    );
                    if let Some(diagnostic) = operation.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for finding in report.findings {
                    println!(
                        "{} .{} handler=0x{:x} {} module={} offset={} symbol={}",
                        finding.operations_symbol,
                        finding.member,
                        finding.handler_address,
                        finding.resolution,
                        finding.module_name.as_deref().unwrap_or("unknown"),
                        finding.module_offset.map_or_else(
                            || "unknown".to_string(),
                            |offset| format!("0x{offset:x}")
                        ),
                        finding.module_symbol.as_deref().unwrap_or("unknown")
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckFops {
            image,
            inode,
            max_results,
            json,
        } => {
            let inode = inode.as_deref().map(parse_file_offset).transpose()?;
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_fops(&image, inode, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("Operations tables: {}", report.operations_tables_checked);
                println!(
                    "Function pointers checked: {}",
                    report.function_pointers_checked
                );
                println!("Handler candidates: {}", report.finding_count);
                println!(
                    "Module symbols: {} ({})",
                    report.module_symbol_count, report.module_symbol_status
                );
                for finding in report.findings {
                    println!(
                        "{} file_operations.{}=0x{:x} module={} offset={} symbol={} resolution={}",
                        finding.object,
                        finding.member,
                        finding.handler_address,
                        finding.module.as_deref().unwrap_or("unknown"),
                        finding.module_offset.map_or_else(
                            || "unknown".to_string(),
                            |offset| format!("0x{offset:x}")
                        ),
                        finding.module_symbol.as_deref().unwrap_or("unknown"),
                        finding.resolution
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckInlineKernel {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_inline_kernel(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Candidate addresses checked: {}", report.functions_checked);
                println!("Inline redirect leads: {}", report.finding_count);
                for finding in report.findings {
                    println!(
                        "{} at 0x{:x}: {} -> 0x{:x} module={} bytes={}",
                        finding.symbol,
                        finding.function_address,
                        finding.hook_type,
                        finding.target_address,
                        finding.target_module.as_deref().unwrap_or("unknown"),
                        finding.preview_hex
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxHiddenModules {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_hidden_modules(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Unlisted module candidates: {}", report.candidate_count);
                println!(
                    "Unlisted structure candidates scanned: {}",
                    report.scanned_unlisted_candidate_count
                );
                println!(
                    "Rejected by self-reference mismatch: {}",
                    report.self_reference_rejected_candidate_count
                );
                println!(
                    "Unverified self-reference leads: {}",
                    report.unverified_candidate_count
                );
                println!(
                    "Rejected by allocation bounds/alignment: {}",
                    report.allocation_filtered_candidate_count
                );
                if let (Some(start), Some(end)) =
                    (report.allocation_range_start, report.allocation_range_end)
                {
                    println!(
                        "Module allocation range: 0x{start:x}..0x{end:x} (alignment {})",
                        report.allocation_alignment.unwrap_or(1)
                    );
                }
                println!(
                    "Unknown active-list membership: {}",
                    report.unknown_membership_count
                );
                for candidate in report.candidates {
                    println!(
                        "{} offset=0x{:x} core={:?}+{:?} validation={} active={:?}",
                        candidate.name,
                        candidate.file_offset,
                        candidate.core_base,
                        candidate.core_size,
                        candidate.validation,
                        candidate.active_list_member
                    );
                }
                for candidate in report.unverified_candidates {
                    println!(
                        "unverified lead: {} offset=0x{:x} address={:?} validation={} active={:?}",
                        candidate.name,
                        candidate.file_offset,
                        candidate.kernel_virtual_address,
                        candidate.validation,
                        candidate.active_list_member
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxKeyboardNotifiers {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_keyboard_notifiers(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Notifier entries: {}", report.notifier_count);
                println!("Unresolved callbacks: {}", report.unresolved_callback_count);
                println!(
                    "Module-attributed callbacks: {} ({})",
                    report.module_attributed_callback_count, report.module_scan_status
                );
                println!(
                    "Module symbols: {} ({})",
                    report.module_symbol_callback_count, report.module_symbol_status
                );
                for notifier in report.notifiers {
                    println!(
                        "notifier=0x{:x} callback=0x{:x} {} symbol_source={} module={} offset={} {}",
                        notifier.notifier_address,
                        notifier.callback_address,
                        notifier.resolution,
                        notifier.callback_symbol_source.unwrap_or("unresolved"),
                        notifier.handler_module.as_deref().unwrap_or("unknown"),
                        notifier.module_offset.map_or_else(
                            || "unknown".to_string(),
                            |offset| format!("0x{offset:x}")
                        ),
                        notifier.callback_symbol.as_deref().unwrap_or("unknown")
                    );
                }
                if let Some(diagnostic) = report.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxFiles {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_file_descriptors(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("PID      Process              FD       Inode address    Inode      Path");
                for process in report.processes {
                    for descriptor in process.descriptors {
                        println!(
                            "{:<8} {:<20} {:<8} {:<16} {:<10} {}",
                            process.pid,
                            process.comm,
                            descriptor.fd,
                            descriptor
                                .inode_kernel_address
                                .map_or_else(|| "?".into(), |address| format!("0x{address:016x}")),
                            descriptor
                                .inode_number
                                .map_or_else(|| "-".to_string(), |inode| inode.to_string()),
                            descriptor.path.as_deref().unwrap_or("")
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
            }
        }
        Command::LinuxLsof {
            image,
            pid,
            files_only,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_lsof(&image, pid, files_only, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release.as_deref() {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source.as_deref() {
                    println!("Profile: {source}");
                }
                println!(
                    "PID      TID      Process              FD       Device     Inode      Type             Mode       Size       Accessed UTC                    Modified UTC                   Changed UTC                    Path"
                );
                for file in report.files {
                    println!(
                        "{:<8} {:<8} {:<20} {:<8} {:<10} {:<10} {:<16} {:<10} {:<10} {:<30} {:<30} {:<30} {}",
                        file.tgid,
                        file.pid,
                        file.process,
                        file.fd,
                        file.device.as_deref().unwrap_or("?"),
                        file.inode
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        file.inode_type.unwrap_or("?"),
                        file.mode.as_deref().unwrap_or("?"),
                        file.size
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        file.accessed_utc.as_deref().unwrap_or("?"),
                        file.modified_utc.as_deref().unwrap_or("?"),
                        file.changed_utc.as_deref().unwrap_or("?"),
                        file.path.as_deref().unwrap_or("?")
                    );
                    if let Some(diagnostic) = file.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxKernelOpenedFiles {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_kernel_opened_files(&image, &tasks, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("File references: {}", report.total_descriptors);
                for process in report.processes {
                    for descriptor in process.descriptors {
                        println!(
                            "PID {} ({}) FD {} inode={} path={}",
                            process.pid,
                            process.comm,
                            descriptor.fd,
                            descriptor
                                .inode_number
                                .map_or_else(|| "?".into(), |inode| inode.to_string()),
                            descriptor.path.as_deref().unwrap_or("<unavailable>")
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxGetcwd {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_getcwd(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Profile: {}",
                    report.profile_source.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Resolved: {}/{}",
                    report.resolved_count, report.candidate_count
                );
                println!("PID      TGID     Process              CWD");
                for process in report.processes {
                    println!(
                        "{:<8} {:<8} {:<20} {}",
                        process.pid,
                        process.tgid,
                        process.comm,
                        process.cwd.as_deref().unwrap_or("<unavailable>")
                    );
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCpuinfo {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_cpuinfo(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Profile: {}",
                    report.profile_source.as_deref().unwrap_or("unknown")
                );
                println!("Source: {}", report.source.unwrap_or("unknown"));
                println!("Online CPUs: {}", report.online_cpu_count);
                println!("Processor  Vendor            Model");
                for cpu in report.cpus {
                    println!(
                        "{:<11} {:<17} {}",
                        cpu.processor,
                        cpu.vendor.as_deref().unwrap_or("<unavailable>"),
                        cpu.model.as_deref().unwrap_or("<unavailable>")
                    );
                    if let Some(diagnostic) = cpu.diagnostic {
                        println!("  {diagnostic}");
                    }
                }
                if let Some(diagnostic) = report.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxInfoRegs {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_info_regs(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Profile: {}",
                    report.profile_source.as_deref().unwrap_or("unknown")
                );
                println!("Register source: {}", report.register_source);
                println!(
                    "Recovered tasks: {}/{}",
                    report.recovered_task_count, report.task_count
                );
                for task in report.tasks {
                    println!(
                        "PID {} TGID {} {} active={:?}",
                        task.pid, task.tgid, task.comm, task.active_list_member
                    );
                    if let Some(stack_pointer) = task.stack_pointer {
                        println!("  thread.sp0: 0x{stack_pointer:x}");
                    }
                    for (register, value) in task.registers {
                        println!("  {register:8} 0x{value:016x}");
                    }
                    if let Some(diagnostic) = task.diagnostic {
                        println!("  {diagnostic}");
                    }
                }
                if let Some(diagnostic) = report.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxFbdev {
            image,
            dump_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_fbdev(&image, dump_directory.as_deref(), max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Registered: {:?}", report.registered_count);
                for framebuffer in report.framebuffers {
                    println!(
                        "FB{} {} {}x{} {}bpp size={} state={} address=0x{:x}",
                        framebuffer.index,
                        framebuffer.id,
                        framebuffer.virtual_width,
                        framebuffer.virtual_height,
                        framebuffer.bits_per_pixel,
                        framebuffer.size_bytes,
                        framebuffer.state,
                        framebuffer.screen_base
                    );
                    if let Some(path) = framebuffer.raw_dump_path {
                        println!("  Raw dump: {}", path.display());
                    }
                    if let Some(diagnostic) = framebuffer.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPsCallStack {
            image,
            pid,
            unresolved,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_pscallstack(&image, pid, unresolved, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Tasks scanned: {}", report.task_count);
                println!("Stack values: {}", report.stack_entry_count);
                for task in report.tasks {
                    println!("PID {} {} [{}]", task.pid, task.process_name, task.status);
                    for entry in task.entries {
                        println!(
                            "  stack+0x{:x} 0x{:016x} {}",
                            entry.position * 8,
                            entry.value,
                            entry.symbol_name.as_deref().unwrap_or("<unresolved>")
                        );
                    }
                    if let Some(diagnostic) = task.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxProcessStack {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_process_stack(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Tasks: {}", report.task_count);
                println!("Frames: {}", report.frame_count);
                for process in report.tasks {
                    println!(
                        "PID {} TGID {} {} [{}]",
                        process.pid, process.tgid, process.comm, process.recovery_status
                    );
                    if let Some(ip) = process.instruction_pointer {
                        println!("  IP 0x{ip:x}");
                    }
                    for frame in process.frames {
                        let mapping = frame.executable_mapping.as_deref().unwrap_or("?");
                        println!(
                            "  stack 0x{:x} frame {:?} <- 0x{:x} ({}) {mapping}",
                            frame.stack_slot,
                            frame.frame_pointer,
                            frame.return_address,
                            frame.recovery_method
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxRouteCache {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_route_cache(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Profile: {}",
                    report.profile_source.as_deref().unwrap_or("unknown")
                );
                println!(
                    "Hash mask: {}",
                    report
                        .hash_mask
                        .map_or_else(|| "unknown".into(), |mask| mask.to_string())
                );
                println!("Buckets: {}", report.bucket_count);
                println!("Interface        Destination      Gateway");
                for entry in report.entries {
                    println!(
                        "{:<16} {:<16} {}",
                        entry.device.as_deref().unwrap_or("*"),
                        entry.destination,
                        entry.gateway
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxFindFiles {
            image,
            path,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_find_files(&image, &tasks, max_results, path.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Kernel release: {}",
                    report.kernel_release.as_deref().unwrap_or("unknown")
                );
                println!("Mounts: {}", report.mount_count);
                println!("Dentries visited: {}", report.visited_dentry_count);
                println!(
                    "Paths and inode entries: {} ({} pathless inodes, {} unreadable)",
                    report.total_file_count, report.pathless_inode_count, report.unreadable_count
                );
                println!("Path                                Inode address    Inode      Size");
                for file in report.files {
                    println!(
                        "{:<35} 0x{:012x} {:<10} {}",
                        file.path.as_deref().unwrap_or("<path unavailable>"),
                        file.inode_kernel_address,
                        file.inode_number
                            .map_or_else(|| "-".to_string(), |value| value.to_string()),
                        file.size_bytes
                            .map_or_else(|| "-".to_string(), |value| value.to_string())
                    );
                }
                for check in report.completed_checks {
                    println!("Check: {check}");
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxPageCache {
            image,
            inode_address,
            max_results,
            json,
        } => {
            let inode_address = parse_file_offset(&inode_address)?;
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report = scan_linux_page_cache(&image, &tasks, inode_address, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Inode address: 0x{:016x}", report.inode_kernel_address);
                if let Some(inode) = report.inode_number {
                    println!("Inode number: {inode}");
                }
                if let Some(size) = report.file_size {
                    println!("File size: {size}");
                }
                println!(
                    "Cached pages: {} ({} unreadable)",
                    report.cached_page_count, report.unreadable_page_count
                );
                println!("Index      Physical address   Source offset       Preview");
                for page in report.cached_pages {
                    println!(
                        "{:<10} {:<18} {:<18} {}",
                        page.index,
                        page.physical_address
                            .map_or_else(|| "?".into(), |value| format!("0x{value:016x}")),
                        page.source_file_offset
                            .map_or_else(|| "?".into(), |value| format!("0x{value:x}")),
                        page.preview_hex
                    );
                }
                for check in report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxExportCachedFile {
            image,
            inode_address,
            destination,
            max_results,
            json,
        } => {
            let inode_address = parse_file_offset(&inode_address)?;
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let report =
                export_linux_page_cache(&image, &tasks, inode_address, destination, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Output: {}", report.output_path.display());
                println!("Manifest: {}", report.manifest_path.display());
                println!("Bytes written: {}", report.bytes_written);
                println!(
                    "Recovered pages: {}/{}",
                    report.recovered_page_count, report.expected_page_count
                );
                println!("SHA-256: {}", report.output_sha256);
                for range in report.missing_page_ranges {
                    println!(
                        "Missing source bytes: 0x{:x}-0x{:x} (end exclusive)",
                        range.start_offset, range.end_offset
                    );
                }
            }
        }
        Command::LinuxRecoverFs {
            image,
            destination,
            max_files,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_recover_fs(&image, destination, max_files)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Archive: {}", report.output_path.display());
                println!("Recovered files: {}", report.recovered_file_count);
                println!("Directories: {}", report.directory_count);
                println!("Partial files: {}", report.partial_file_count);
                println!("Skipped entries: {}", report.skipped_entry_count);
                println!("Recovered bytes: {}", report.recovered_bytes);
                if let Some(digest) = report.output_sha256 {
                    println!("SHA-256: {digest}");
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxModules {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_lsmod(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Active module list: {} ({} entries)",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                if let Some(diagnostic) = report.active_list_diagnostic {
                    println!("Active module list check: {diagnostic}");
                }
                println!(
                    "File offset        Physical address  Active  State  Refcount  Code size  Validation                        Name"
                );
                for module in report.modules {
                    println!(
                        "0x{:016x}  {:<16} {:<7} {:<6} {:<9} {:<10} {:<32} {}",
                        module.file_offset,
                        module.physical_address.map_or_else(
                            || "unknown".to_string(),
                            |address| format!("0x{address:x}")
                        ),
                        module
                            .active_list_member
                            .map_or_else(|| "unknown".to_string(), |active| active.to_string()),
                        module.state,
                        module
                            .reference_count
                            .map_or_else(|| "unknown".to_string(), |count| count.to_string()),
                        module
                            .code_size
                            .map_or_else(|| "unknown".to_string(), |size| format!("0x{size:x}")),
                        module.validation,
                        module.name
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxModuleExtract {
            image,
            core_base,
            destination,
            format,
            json,
        } => {
            let core_base = parse_file_offset(&core_base)?;
            let image = MemoryImage::open(image)?;
            match format.as_str() {
                "elf" => {
                    let report = dump_linux_module_elf(&image, core_base, destination)?;
                    if json {
                        emit(&report, true)?;
                    } else {
                        println!("Status: {}", report.status);
                        println!("Module: {}", report.module_name);
                        println!("Core base: 0x{:016x}", report.base_address);
                        println!("Sections: {}", report.section_count);
                        println!(
                            "Reconstructed symbols: {}",
                            report.reconstructed_symbol_count
                        );
                        println!("Module symbol scan: {}", report.module_symbol_scan_status);
                        println!(
                            "Unreadable ranges zero-filled: {}",
                            report.unreadable_ranges.len()
                        );
                        if report.module_symbol_scan_truncated {
                            println!("Module symbol scan truncated: yes");
                        }
                        if let Some(diagnostic) = report.module_symbol_scan_diagnostic {
                            println!("Module symbol diagnostic: {diagnostic}");
                        }
                        println!("Bytes written: {}", report.bytes_written);
                        println!("Format: {}", report.output_format);
                        println!("Output: {}", report.output_path.display());
                        println!("SHA-256: {}", report.output_sha256);
                        for limitation in report.limitations {
                            println!("Limitation: {limitation}");
                        }
                    }
                }
                "raw" => {
                    let report = export_linux_module_core(&image, core_base, destination)?;
                    if json {
                        emit(&report, true)?;
                    } else {
                        println!("Status: {}", report.status);
                        println!("Module: {}", report.module_name);
                        println!("Core base: 0x{:016x}", report.base_address);
                        println!("Bytes written: {}", report.bytes_written);
                        println!("Format: {}", report.output_format);
                        println!("Output: {}", report.output_path.display());
                        println!("SHA-256: {}", report.output_sha256);
                        for limitation in report.limitations {
                            println!("Limitation: {limitation}");
                        }
                    }
                }
                _ => anyhow::bail!("format must be either elf or raw"),
            }
        }
        Command::LinuxModdump {
            image,
            core_base,
            destination,
            json,
        } => {
            let core_base = parse_file_offset(&core_base)?;
            let image = MemoryImage::open(image)?;
            let report = dump_linux_module_elf(&image, core_base, destination)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Module: {}", report.module_name);
                println!("Core base: 0x{:016x}", report.base_address);
                println!("Sections: {}", report.section_count);
                println!("Bytes written: {}", report.bytes_written);
                println!("Format: {}", report.output_format);
                println!("Output: {}", report.output_path.display());
                println!("SHA-256: {}", report.output_sha256);
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxModxview {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_modxview(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                println!(
                    "Memory scan: {} ({} candidates)",
                    report.memory_scan_status, report.memory_scan_candidate_count
                );
                println!(
                    "Active list: {} ({})",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".into(), |count| count.to_string())
                );
                println!(
                    "Sysfs: {} ({} modules)",
                    report.sysfs_list_status, report.sysfs_module_count
                );
                println!("Cross-view discrepancies: {}", report.discrepancy_count);
                println!(
                    "Name                 Scan Candidates Active Sysfs Mask Taints Labels State"
                );
                for row in report.rows {
                    println!(
                        "{:<20} {:<4} {:<10} {:<6} {:<5} {:<18} {:<8} {:<32} {}",
                        row.name,
                        row.memory_scan_candidate,
                        row.memory_candidate_count,
                        row.active_list_member.map_or("?", |member| if member {
                            "yes"
                        } else {
                            "no"
                        }),
                        row.sysfs_member
                            .map_or("?", |member| if member { "yes" } else { "no" }),
                        row.taint_mask
                            .map_or_else(|| "unknown".into(), |mask| format!("0x{mask:x}")),
                        row.taint_string.as_deref().unwrap_or("?"),
                        row.taint_labels
                            .as_ref()
                            .map_or_else(|| "?".into(), |labels| labels.join(",")),
                        row.view_state
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxCheckModules {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_check_modules(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Active modules: {} ({})",
                    report.active_list_status,
                    report
                        .active_module_count
                        .map_or_else(|| "unknown".into(), |n| n.to_string())
                );
                println!(
                    "Sysfs modules: {} ({})",
                    report.sysfs_list_status, report.sysfs_module_count
                );
                println!("Sysfs-only candidates: {}", report.candidate_count);
                for name in report.unlisted_sysfs_modules {
                    println!("{name}");
                }
                if let Some(diagnostic) = report.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxNetfilter {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_netfilter(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!("Network namespaces: {}", report.network_namespace_count);
                println!("Hook registrations: {}", report.hook_count);
                println!("Unresolved handlers: {}", report.unresolved_handler_count);
                for hook in report.hooks {
                    println!(
                        "netns={} {} {} priority={} handler=0x{:x} module={} symbol={} resolution={}",
                        hook.network_namespace_id,
                        hook.protocol,
                        hook.hook,
                        hook.priority,
                        hook.handler_address,
                        hook.module.as_deref().unwrap_or("unknown"),
                        hook.symbol.as_deref().unwrap_or("unknown"),
                        hook.resolution
                    );
                }
                if let Some(diagnostic) = report.diagnostic {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxTcp {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_tcp(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "TCP active-table status: {} (entries: {})",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                println!(
                    "File offset        State          Active-table  Local endpoint                    Remote endpoint                   Owners"
                );
                for socket in report.sockets {
                    println!(
                        "0x{:016x}  {:<14} {:<13} {}:{} -> {}:{}  {} ({})",
                        socket.file_offset,
                        socket.state,
                        socket
                            .active_list_member
                            .map_or_else(|| "unknown".to_string(), |member| member.to_string()),
                        socket.local_address,
                        socket.local_port,
                        socket.remote_address,
                        socket.remote_port,
                        socket
                            .owners
                            .iter()
                            .map(|owner| format!("{}:{}", owner.comm, owner.fd))
                            .collect::<Vec<_>>()
                            .join(","),
                        socket.owner_status
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxUdp {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_udp(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "UDP active-table status: {} (entries: {})",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                println!(
                    "File offset        State          Active-table  Local endpoint                    Remote endpoint                   Owners"
                );
                for socket in report.sockets {
                    println!(
                        "0x{:016x}  {:<14} {:<13} {}:{} -> {}:{}  {} ({})",
                        socket.file_offset,
                        socket.state,
                        socket
                            .active_list_member
                            .map_or_else(|| "unknown".to_string(), |member| member.to_string()),
                        socket.local_address,
                        socket.local_port,
                        socket.remote_address,
                        socket.remote_port,
                        socket
                            .owners
                            .iter()
                            .map(|owner| format!("{}:{}", owner.comm, owner.fd))
                            .collect::<Vec<_>>()
                            .join(","),
                        socket.owner_status
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxNetscan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_network(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release.as_deref() {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source.as_deref() {
                    println!("Profile: {source}");
                }
                println!(
                    "TCP sockets: {} (active table: {}, entries: {})",
                    report.tcp_sockets.len(),
                    report.tcp_active_list_status,
                    report
                        .tcp_active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                for socket in &report.tcp_sockets {
                    println!(
                        "TCP 0x{:016x} {:<14} {}:{} -> {}:{} owners={} ({})",
                        socket.file_offset,
                        socket.state,
                        socket.local_address,
                        socket.local_port,
                        socket.remote_address,
                        socket.remote_port,
                        socket
                            .owners
                            .iter()
                            .map(|owner| format!("{}:{}", owner.comm, owner.fd))
                            .collect::<Vec<_>>()
                            .join(","),
                        socket.owner_status
                    );
                }
                println!(
                    "UDP sockets: {} (active table: {}, entries: {})",
                    report.udp_sockets.len(),
                    report.udp_active_list_status,
                    report
                        .udp_active_list_count
                        .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                );
                for socket in &report.udp_sockets {
                    println!(
                        "UDP 0x{:016x} {:<14} {}:{} -> {}:{} owners={} ({})",
                        socket.file_offset,
                        socket.state,
                        socket.local_address,
                        socket.local_port,
                        socket.remote_address,
                        socket.remote_port,
                        socket
                            .owners
                            .iter()
                            .map(|owner| format!("{}:{}", owner.comm, owner.fd))
                            .collect::<Vec<_>>()
                            .join(","),
                        socket.owner_status
                    );
                }
                println!(
                    "Raw IP sockets: {}{}",
                    report.ip_sockets.len(),
                    if report.ip_truncated {
                        " (truncated)"
                    } else {
                        ""
                    }
                );
                for socket in &report.ip_sockets {
                    println!(
                        "IP  0x{:016x} protocol={} type={} {}:{} -> {}:{} owners={} ({})",
                        socket.file_offset,
                        socket.protocol_number,
                        socket.socket_type,
                        socket.local_address,
                        socket.local_port,
                        socket.remote_address,
                        socket.remote_port,
                        socket
                            .owners
                            .iter()
                            .map(|owner| format!("{}:{}", owner.comm, owner.fd))
                            .collect::<Vec<_>>()
                            .join(","),
                        socket.owner_status
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxNetstat {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_netstat(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release.as_deref() {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source.as_deref() {
                    println!("Profile: {source}");
                }
                println!("Recovered processes: {}", report.process_count);
                println!("Recovered file descriptors: {}", report.descriptor_count);
                println!(
                    "TCP sockets: {}{}",
                    report.tcp_sockets.len(),
                    if report.tcp_truncated {
                        " (truncated)"
                    } else {
                        ""
                    }
                );
                for socket in &report.tcp_sockets {
                    println!(
                        "TCP 0x{:016x} {:<14} {}:{} -> {}:{}",
                        socket.file_offset,
                        socket.state,
                        socket.local_address,
                        socket.local_port,
                        socket.remote_address,
                        socket.remote_port
                    );
                }
                println!(
                    "UDP sockets: {}{}",
                    report.udp_sockets.len(),
                    if report.udp_truncated {
                        " (truncated)"
                    } else {
                        ""
                    }
                );
                for socket in &report.udp_sockets {
                    println!(
                        "UDP 0x{:016x} {:<14} {}:{} -> {}:{}",
                        socket.file_offset,
                        socket.state,
                        socket.local_address,
                        socket.local_port,
                        socket.remote_address,
                        socket.remote_port
                    );
                }
                println!(
                    "Unix sockets: {}{}",
                    report.unix_sockets.len(),
                    if report.unix_truncated {
                        " (truncated)"
                    } else {
                        ""
                    }
                );
                for socket in &report.unix_sockets {
                    println!(
                        "UNIX 0x{:016x} {:<14} {}",
                        socket.file_offset,
                        socket.state,
                        socket.path.as_deref().unwrap_or("<unnamed>")
                    );
                }
                println!(
                    "Packet sockets: {} (scan status: {}){}",
                    report.packet_sockets.len(),
                    report.packet_scan_status,
                    if report.packet_truncated {
                        " (truncated)"
                    } else {
                        ""
                    }
                );
                for socket in &report.packet_sockets {
                    println!(
                        "PACKET 0x{:016x} inode={} owners={}",
                        socket.socket_address,
                        socket.inode_number,
                        socket
                            .owners
                            .iter()
                            .map(|owner| format!("{}:{}:{}", owner.comm, owner.pid, owner.fd))
                            .collect::<Vec<_>>()
                            .join(",")
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxSockScan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_sockscan(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release.as_deref() {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source.as_deref() {
                    println!("Profile: {source}");
                }
                println!(
                    "Sockets: {} (inet: {}, Unix: {}, packet: {}, descriptors: {}, destructor signatures: {} / {}){}",
                    report.socket_count,
                    report.tcp_udp_raw_status,
                    report.unix_status,
                    report.packet_status,
                    report.descriptor_status,
                    report.signature_scan_status,
                    report.signature_candidate_count,
                    if report.truncated { " (truncated)" } else { "" }
                );
                println!(
                    "Offset             Family    Type          Protocol  Source -> Destination  State  Owners"
                );
                for socket in report.sockets {
                    let source = endpoint(
                        socket.source_address.as_deref(),
                        socket.source_port.as_deref(),
                    );
                    let destination = endpoint(
                        socket.destination_address.as_deref(),
                        socket.destination_port.as_deref(),
                    );
                    println!(
                        "0x{:016x} {:<9} {:<13} {:<9} {} -> {}  {}  {}",
                        socket.offset,
                        socket.family,
                        socket.socket_type,
                        socket.protocol,
                        source,
                        destination,
                        socket.state.as_deref().unwrap_or("-"),
                        socket.owners.len()
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxSockstat {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_linux_sockstat(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release.as_deref() {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source.as_deref() {
                    println!("Profile: {source}");
                }
                println!("Socket descriptors: {}", report.socket_descriptor_count);
                for socket in report.sockets {
                    println!(
                        "pid={} tgid={} comm={} fd={} socket={:#x} family={} type={} protocol={} state={} filter={} bpf_type={} bpf_id={} bpf_name={}",
                        socket.pid,
                        socket.tgid,
                        socket.comm,
                        socket.fd,
                        socket.socket_address,
                        socket.family.as_deref().unwrap_or("?"),
                        socket.socket_type.as_deref().unwrap_or("?"),
                        socket.protocol.as_deref().unwrap_or("?"),
                        socket.state.as_deref().unwrap_or("?"),
                        socket
                            .filter_address
                            .map_or_else(|| "-".to_string(), |value| format!("{value:#x}")),
                        socket.bpf_filter_type.as_deref().unwrap_or("-"),
                        socket
                            .bpf_program_id
                            .map_or_else(|| "-".to_string(), |value| value.to_string()),
                        socket.bpf_program_name.as_deref().unwrap_or("-"),
                    );
                    if let Some(diagnostic) = socket.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::LinuxUnixSockets {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            let descriptors = scan_linux_file_descriptors(&image, &tasks, None, 100_000)?;
            let report = scan_linux_unix_sockets_with_descriptors(
                &image,
                &tasks,
                &descriptors,
                max_results,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(release) = report.kernel_release {
                    println!("Kernel release: {release}");
                }
                if let Some(source) = report.profile_source {
                    println!("Profile: {source}");
                }
                println!(
                    "Active socket table: {}{}",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map(|count| format!(" ({count} entries validated)"))
                        .unwrap_or_default()
                );
                if let Some(diagnostic) = &report.active_list_diagnostic {
                    println!("Active-table detail: {diagnostic}");
                }
                println!(
                    "File offset        Type       State      Table member  Path -> Peer (owners)"
                );
                for socket in report.sockets {
                    println!(
                        "0x{:016x}  {:<10} {:<10} {:<13} {} -> {} ({})",
                        socket.file_offset,
                        socket.socket_type,
                        socket.state,
                        socket
                            .active_list_member
                            .map_or_else(|| "unknown".to_string(), |active| active.to_string()),
                        socket.path.as_deref().unwrap_or("unknown"),
                        socket.peer_path.as_deref().unwrap_or("unknown"),
                        socket.owners.len()
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Processes {
            image,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = if let Some(pdb) = pdb {
                scan_windows_processes_with_pdb(&image, max_results, &pdb)?
            } else {
                scan_windows_processes(&image, max_results)?
            };
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Page-frame source: {}", report.page_frame_source);
                println!(
                    "Active list: {}{}",
                    report.active_list_status,
                    report
                        .active_list_count
                        .map(|count| format!(" ({count} entries validated)"))
                        .unwrap_or_default()
                );
                if let Some(diagnostic) = &report.active_list_diagnostic {
                    println!("Active-list detail: {diagnostic}");
                }
                println!(
                    "Offset             Kernel VA          PID      PPID     Active   Image name"
                );
                for process in &report.processes {
                    println!(
                        "0x{:016x}  {:<18} {:<8} {:<8} {:<8} {}",
                        process.file_offset,
                        process
                            .kernel_virtual_address
                            .map(|address| format!("0x{address:016x}"))
                            .unwrap_or_else(|| "-".to_string()),
                        process.pid,
                        process.parent_pid,
                        match process.active_list_member {
                            Some(true) => "yes",
                            Some(false) => "no",
                            None => "unknown",
                        },
                        process.image_name
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPsList {
            image,
            pids,
            pdb,
            physical,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_pslist(&image, &pids, max_results, physical, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Active list: {}", report.active_list_status);
                println!(
                    "Processes: {} / {} candidates",
                    report.process_count, report.candidate_count
                );
                println!(
                    "OFFSET ({})  PID      PPID     IMAGE NAME             THREADS HANDLES SESSION WOW64 CREATE TIME                  EXIT TIME",
                    if physical { "P" } else { "V" }
                );
                for process in report.processes {
                    println!(
                        "{} {:<8} {:<8} {:<22} {:<7} {:<7} {:<7} {:<5} {:<28} {}",
                        process
                            .offset
                            .map_or_else(|| "?".into(), |offset| format!("0x{offset:016x}")),
                        process.pid,
                        process.ppid,
                        process.image_name,
                        process
                            .threads
                            .map_or_else(|| "N/A".into(), |v| v.to_string()),
                        process
                            .handles
                            .map_or_else(|| "N/A".into(), |v| v.to_string()),
                        process
                            .session_id
                            .map_or_else(|| "N/A".into(), |v| v.to_string()),
                        process
                            .wow64
                            .map_or_else(|| "N/A".into(), |v| v.to_string()),
                        process.create_time.as_deref().unwrap_or("N/A"),
                        process.exit_time.as_deref().unwrap_or("N/A")
                    );
                }
                if let Some(diagnostic) = report.active_list_diagnostic {
                    println!("Active-list diagnostic: {diagnostic}");
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPsScan {
            image,
            pids,
            pdb,
            physical,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_psscan(&image, &pids, max_results, physical, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "Pool candidates: {}; structurally valid process candidates: {}; matched processes: {}",
                    report.pool_candidate_count,
                    report.structurally_valid_process_count,
                    report.process_count
                );
                println!(
                    "Pool scan: {}; process scan: {}",
                    report.pool_scan_status, report.process_scan_status
                );
                println!(
                    "OFFSET ({})  PID      PPID     IMAGE NAME             POOL TAG THREADS HANDLES SESSION WOW64 ACTIVE CREATE TIME                  EXIT TIME FILE OUTPUT",
                    if physical { "P" } else { "V" }
                );
                for process in report.processes {
                    println!(
                        "{} {:<8} {:<8} {:<22} {:<8} {:<7} {:<7} {:<7} {:<5} {:<6} {:<28} {:<28} {}",
                        process
                            .offset
                            .map_or_else(|| "?".into(), |offset| format!("0x{offset:016x}")),
                        process.pid,
                        process.ppid,
                        process.image_name,
                        process.pool_tag,
                        process
                            .threads
                            .map_or_else(|| "N/A".into(), |value| value.to_string()),
                        process
                            .handles
                            .map_or_else(|| "N/A".into(), |value| value.to_string()),
                        process
                            .session_id
                            .map_or_else(|| "N/A".into(), |value| value.to_string()),
                        process
                            .wow64
                            .map_or_else(|| "N/A".into(), |value| value.to_string()),
                        process
                            .active_list_member
                            .map_or_else(|| "?".into(), |value| value.to_string()),
                        process.create_time.as_deref().unwrap_or("N/A"),
                        process.exit_time.as_deref().unwrap_or("N/A"),
                        process.file_output
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPsxview {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_psxview(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Physical candidate scan: {}; active process list: {}; PspCidTable: {}; CSRSS handles: {}; ETHREAD owners: {}",
                    report.physical_candidate_scan_status,
                    report.active_process_list_status,
                    report.psp_cid_table_status,
                    report.csrss_process_handle_status,
                    report.thread_owner_status
                );
                println!(
                    "PID      Candidate  Active  CID     CSRSS   Thread  Assessment           Image name"
                );
                for row in &report.rows {
                    println!(
                        "{:<8} {:<10} {:<7} {:<7} {:<7} {:<7} {:<21} {}",
                        row.pid,
                        row.physical_candidate_scan
                            .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                        row.active_process_list
                            .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                        row.psp_cid_table
                            .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                        row.csrss_process_handle
                            .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                        row.thread_owner_pid
                            .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                        row.assessment,
                        row.image_name
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsStatistics { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_statistics(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Architecture: {}", report.architecture);
                if let Some(dtb) = report.directory_table_base {
                    println!("Directory table base: 0x{dtb:x}");
                }
                println!("Valid mapping extents: {}", report.valid_mapping_count);
                println!("Valid 4 KiB pages: {}", report.valid_4k_page_count);
                println!("Large page mappings: {}", report.large_page_mappings);
                println!(
                    "Nonpresent mapping extents: {}",
                    report.nonpresent_mapping_count
                );
                println!(
                    "Nonpresent 4 KiB pages: {}",
                    report.nonpresent_4k_page_count
                );
                println!(
                    "Unreadable mapping extents: {}",
                    report.unreadable_mapping_count
                );
                println!(
                    "Unreadable 4 KiB pages: {}",
                    report.unreadable_4k_page_count
                );
                println!("Page tables read: {}", report.page_tables_read);
                if report.truncated {
                    println!("Scan truncated: yes");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsVirtmap { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_virtmap(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                if let Some(base) = report.kernel_base {
                    println!("Kernel base: 0x{base:x}");
                }
                println!("Region                    Start               End                 Size");
                for region in &report.regions {
                    println!(
                        "{:<25} 0x{:016x} 0x{:016x} 0x{:016x}",
                        region.region_type,
                        region.start_address,
                        region.end_address_inclusive,
                        region.size_bytes
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsTruecryptPassphrase {
            image,
            minimum_length,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_truecrypt_passphrases(&image, minimum_length, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Loaded-module list: {}", report.module_list_status);
                println!("TrueCrypt modules: {}", report.truecrypt_module_count);
                println!("Data sections scanned: {}", report.data_sections_scanned);
                println!("Passphrases: {}", report.passphrases.len());
                for candidate in &report.passphrases {
                    println!(
                        "0x{:016x} len={} null_terminated={} {}",
                        candidate.passphrase_address,
                        candidate.length,
                        candidate.null_terminated,
                        candidate.passphrase
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsTruecryptSummary {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_truecrypt_summary(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Evidence rows: {}", report.evidence.len());
                for source in &report.sources {
                    println!(
                        "Source {}: {} ({} matching rows)",
                        source.source_plugin, source.status, source.evidence_count
                    );
                }
                for item in &report.evidence {
                    println!(
                        "{} [{}] {}{}",
                        item.evidence_type,
                        item.source_plugin,
                        item.summary,
                        item.pid
                            .map_or_else(String::new, |pid| format!(" pid={pid}"))
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsTruecryptMaster {
            image,
            version,
            output_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_truecrypt_master_keys(
                &image,
                &version,
                max_results,
                output_directory.as_deref(),
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("TrueCrypt layout: {}", report.truecrypt_version_layout);
                println!("Device tree: {}", report.device_tree_status);
                println!("Master keys: {}", report.master_keys.len());
                for key in &report.master_keys {
                    println!(
                        "device=0x{:016x} volume={} hidden={:?} algorithm={} mode={} key_sha256={}{}",
                        key.device_object_address,
                        key.volume_path.as_deref().unwrap_or("<unknown>"),
                        key.hidden_volume,
                        key.encryption_algorithm.unwrap_or("unknown"),
                        key.cipher_mode.unwrap_or("unknown"),
                        key.key_sha256,
                        key.dump_path
                            .as_ref()
                            .map_or_else(String::new, |path| format!(" dump={}", path.display()))
                    );
                    println!("Master key: {}", key.key_hex);
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsVerinfo {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_verinfo(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Process modules: {}", report.process_modules_status);
                println!("Kernel modules: {}", report.kernel_modules_status);
                println!("Images scanned: {}", report.modules_scanned);
                println!(
                    "PID      Process          Base              Name                           Major Minor Product Build"
                );
                for record in &report.records {
                    println!(
                        "{:<8} {:<16} 0x{:016x} {:<30} {:>5} {:>5} {:>7} {:>5}",
                        record.pid.map_or_else(|| "-".into(), |pid| pid.to_string()),
                        record.process_name.as_deref().unwrap_or("-"),
                        record.image_base,
                        record.image_name,
                        display_version(record.major),
                        display_version(record.minor),
                        display_version(record.product),
                        display_version(record.build)
                    );
                    if let Some(file_version) = &record.file_version {
                        println!("  file version: {file_version}");
                    }
                    if let Some(flags) = &record.flags {
                        println!("  flags: {flags}");
                    }
                    if let Some(file_os) = &record.file_os {
                        println!("  OS: {file_os}");
                    }
                    if let Some(file_type) = &record.file_type {
                        println!("  file type: {file_type}");
                    }
                    if let Some(file_date) = record.file_date {
                        println!("  file date: 0x{file_date:016x}");
                    }
                    for (name, value) in &record.info_strings {
                        println!("  {name}: {value}");
                    }
                    if let Some(diagnostic) = &record.diagnostic {
                        println!("  diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsIat {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_iat(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Process scan: {}", report.process_scan_status);
                println!("Processes scanned: {}", report.processes_scanned);
                println!("Imports scanned: {}", report.imports_scanned);
                println!(
                    "PID      Process          Library                 Bound Function                         IAT slot         Resolved target"
                );
                for entry in &report.entries {
                    println!(
                        "{:<8} {:<16} {:<23} {:<5} {:<34} 0x{:016x} {}",
                        entry.pid,
                        entry.process_name,
                        entry.library,
                        entry.bound,
                        entry.function,
                        entry.address,
                        entry
                            .resolved_address
                            .map_or_else(|| "-".to_string(), |address| format!("0x{address:016x}"))
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsApiHooks {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_api_hooks(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("IAT scan: {}", report.iat_scan_status);
                println!("Module scan: {}", report.module_scan_status);
                println!("Imports checked: {}", report.imports_checked);
                println!(
                    "PID      Process          Library                 Function                         Target             Module             Classification"
                );
                for finding in &report.findings {
                    println!(
                        "{:<8} {:<16} {:<23} {:<32} {:<18} {:<18} {}",
                        finding.pid,
                        finding.process_name,
                        finding.library,
                        finding.function,
                        finding
                            .resolved_address
                            .map_or_else(|| "-".into(), |address| format!("0x{address:016x}")),
                        finding.resolved_module.as_deref().unwrap_or("-"),
                        finding.classification
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsImpScan {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_impscan(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Import scan: {}", report.import_scan_status);
                println!("Call sites: {}", report.call_site_count);
                println!(
                    "PID      Process          Branch Instruction       IAT slot           Import"
                );
                for call in &report.calls {
                    println!(
                        "{:<8} {:<16} {:<6} 0x{:016x} 0x{:016x} {}!{}",
                        call.pid,
                        call.process_name,
                        call.branch,
                        call.instruction_address,
                        call.import_slot_address,
                        call.library,
                        call.function
                    );
                }
                for process in &report.processes {
                    if let Some(diagnostic) = &process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsDirectSystemCalls {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_direct_syscalls(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Processes: {}; VAD regions: {}; bytes scanned: {}; truncated: {}",
                    report.processes_scanned,
                    report.regions_scanned,
                    report.bytes_scanned,
                    report.truncated
                );
                println!("PID      Process          Address            Range                Path");
                for finding in &report.findings {
                    println!(
                        "{:<8} {:<16} 0x{:016x} 0x{:016x}-0x{:016x} {}",
                        finding.pid,
                        finding.process_name,
                        finding.address,
                        finding.range_start,
                        finding.range_end,
                        finding.range_path.as_deref().unwrap_or("<private>")
                    );
                    println!("         {}", finding.disassembly);
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsIndirectSystemCalls {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_indirect_syscalls(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Processes: {}; VAD regions: {}; bytes scanned: {}; truncated: {}",
                    report.processes_scanned,
                    report.regions_scanned,
                    report.bytes_scanned,
                    report.truncated
                );
                println!(
                    "PID      Process          Address            Syscall target      Range path"
                );
                for finding in &report.findings {
                    println!(
                        "{:<8} {:<16} 0x{:016x} 0x{:016x} {}",
                        finding.pid,
                        finding.process_name,
                        finding.address,
                        finding.syscall_instruction,
                        finding.range_path.as_deref().unwrap_or("<private>")
                    );
                    println!("         {}", finding.disassembly);
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsEtwPatch {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_etwpatch(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Functions scanned: {}", report.functions_scanned);
                println!(
                    "PID      Process          DLL          Function                    Address            Opcode"
                );
                for finding in &report.findings {
                    println!(
                        "{:<8} {:<16} {:<12} {:<27} 0x{:016x} {:02x} ({})",
                        finding.pid,
                        finding.process_name,
                        finding.dll,
                        finding.function,
                        finding.address,
                        finding.first_byte,
                        finding.opcode
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsUnhookedSystemCalls {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_unhooked_syscalls(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Functions: {}; distinct implementations: {}",
                    report.functions_scanned, report.distinct_implementation_count
                );
                println!("Function                         Arch Distinct Samples Classification");
                for finding in &report.findings {
                    println!(
                        "{:<32} {:<4} {:>8} {:>7} {}",
                        finding.function,
                        finding.architecture,
                        finding.distinct_implementations,
                        finding.total_implementations,
                        finding.classification
                    );
                    for implementation in &finding.implementations {
                        let process_list = implementation
                            .processes
                            .iter()
                            .map(|process| format!("{}:{}", process.pid, process.process_name))
                            .collect::<Vec<_>>()
                            .join(", ");
                        println!(
                            "  {} count={} bytes={} [{}]",
                            implementation.implementation_id,
                            implementation.process_count,
                            implementation.bytes_hex,
                            process_list
                        );
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPeSymbols {
            image,
            module,
            symbols,
            addresses,
            source,
            pid,
            max_results,
            json,
        } => {
            if symbols.is_empty() && addresses.is_empty() {
                anyhow::bail!("provide at least one --symbol or --address query");
            }
            let image = MemoryImage::open(image)?;
            let addresses = addresses
                .iter()
                .map(|address| parse_file_offset(address))
                .collect::<Result<Vec<_>>>()?;
            let report = scan_windows_pe_symbols_from_source(
                &image,
                &module,
                &symbols,
                &addresses,
                &source,
                pid,
                max_results,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Source: {}; Module: {}; resolved symbols: {}",
                    report.source, report.selected_module, report.resolved_symbols
                );
                println!(
                    "PID      Process          Symbol                         Query              Address            RVA"
                );
                for finding in &report.findings {
                    println!(
                        "{:<8} {:<16} {:<29} {:<18} 0x{:016x} 0x{:08x}",
                        finding.pid,
                        finding.process_name,
                        finding.symbol,
                        finding
                            .requested_address
                            .map_or_else(|| "name".into(), |address| format!("0x{address:x}")),
                        finding.address,
                        finding.rva
                    );
                }
                for process in &report.processes {
                    if !process.unresolved_symbols.is_empty() {
                        println!(
                            "PID {} unresolved: {}",
                            process.pid,
                            process.unresolved_symbols.join(", ")
                        );
                    }
                    if !process.unresolved_addresses.is_empty() {
                        println!(
                            "PID {} unresolved addresses: {}",
                            process.pid,
                            process
                                .unresolved_addresses
                                .iter()
                                .map(|address| format!("0x{address:x}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSkeletonKeyCheck {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_skeleton_key_check(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "PID      Process          Structure          Initialize         Decrypt            Hook suspected"
                );
                for finding in &report.findings {
                    println!(
                        "{:<8} {:<16} 0x{:016x} 0x{:016x} 0x{:016x} {}",
                        finding.pid,
                        finding.process_name,
                        finding.structure_address,
                        finding.initialize,
                        finding.decrypt,
                        finding.hook_suspected
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsObjTypeScan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_objtypescan(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Validated object types: {}; scanned tags: {}; rejected candidates: {}",
                    report.candidates_validated,
                    report.candidates_scanned,
                    report.candidates_rejected
                );
                for candidate in &report.candidates {
                    println!(
                        "{} {:<20} objects={:?} handles={:?} key={:?} type={:?} @ {:?}",
                        candidate.validation_status,
                        candidate.name.as_deref().unwrap_or("<unnamed>"),
                        candidate.total_number_of_objects,
                        candidate.total_number_of_handles,
                        candidate.key,
                        candidate.type_info_pool_type,
                        candidate.object_type_virtual_address
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPoolScan {
            image,
            tags,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_pool_with_pdb(&image, &tags, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Tags: {}; candidates: {}; accepted: {}; rejected: {}",
                    report.tag_filter.join(", "),
                    report.candidates.len(),
                    report.accepted_candidates,
                    report.rejected_candidates
                );
                println!(
                    "Tag  Known type                Header file offset   Object physical address    Size Type"
                );
                for candidate in &report.candidates {
                    println!(
                        "{:<4} {:<25} 0x{:016x} {:>24} {:>8} 0x{:02x}",
                        candidate.tag,
                        candidate.known_object_type.unwrap_or("unknown"),
                        candidate.header_file_offset,
                        candidate
                            .object_physical_address
                            .map(|value| format!("0x{value:016x}"))
                            .unwrap_or_else(|| "unmapped".into()),
                        candidate.allocation_size,
                        candidate.pool_type
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsMultiScan {
            image,
            max_results_per_scanner,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_multiscan(&image, max_results_per_scanner)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Windows layout: {}",
                    report.selected_layout.unwrap_or("unavailable")
                );
                println!("Scanners run: {}", report.scanners_run);
                println!("Complete: {}", report.complete_scanners.join(", "));
                println!("Incomplete: {}", report.incomplete_scanners.join(", "));
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsRaw2Dmp {
            image,
            output,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = convert_windows_raw_to_dmp(&image, &output)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Debugger version: {}.{} {}",
                    report.debugger_major_version,
                    report.debugger_minor_version,
                    report.architecture
                );
                println!(
                    "Physical runs: {}  pages: {}",
                    report.physical_runs, report.physical_pages
                );
                println!(
                    "Bytes written: {}  SHA-256: {}",
                    report.bytes_written, report.sha256
                );
                println!("Output: {}", report.destination.display());
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPoolPeek {
            image,
            tag,
            min_size,
            max_size,
            paged,
            preview_bytes,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_pool_peek(
                &image,
                &tag,
                min_size,
                max_size,
                paged,
                preview_bytes,
                max_results,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Tag {} | size {}..={} | {} pool | candidates {}",
                    report.tag,
                    report.min_size,
                    report.max_size,
                    if report.paged_pool {
                        "paged"
                    } else {
                        "nonpaged"
                    },
                    report.rows.len()
                );
                for row in &report.rows {
                    println!(
                        "Pool header 0x{:016x} | allocation {} bytes | {}",
                        row.candidate
                            .header_physical_address
                            .unwrap_or(row.candidate.header_file_offset),
                        row.candidate.allocation_size,
                        row.pool_class
                    );
                    for line in &row.hexdump {
                        println!("{line}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPoolTracker {
            image,
            tags,
            show_free,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_pool_tracker(&image, &tags, show_free, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "KDBG source: {}",
                    report.kdbg_source.unwrap_or("unavailable")
                );
                println!(
                    "PoolTrackTable: {} entries at {} | scanned {} | returned {}",
                    report
                        .pool_track_table_entries
                        .map_or_else(|| "unknown".into(), |value| value.to_string()),
                    report
                        .pool_track_table_address
                        .map_or_else(|| "unknown".into(), |value| format!("0x{value:016x}")),
                    report.scanned_entries,
                    report.returned_entries
                );
                println!("Tag  NpAllocs NpFrees NpBytes PgAllocs PgFrees PgBytes");
                for row in &report.rows {
                    println!(
                        "{:<4} {:>8} {:>7} {:>7} {:>8} {:>7} {:>7}",
                        row.tag,
                        row.nonpaged_allocations,
                        row.nonpaged_frees,
                        row.nonpaged_bytes,
                        row.paged_allocations,
                        row.paged_frees,
                        row.paged_bytes
                    );
                }
                println!(
                    "Totals cover all matching rows: {}",
                    report.totals_cover_all_matching_rows
                );
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsHashdump {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_hashdump(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("SYSTEM hive: {}", report.system_hive_status);
                println!("SAM hive: {}", report.sam_hive_status);
                println!("Boot key: {}", report.bootkey_status);
                println!("Users: {}", report.users_scanned);
                println!(
                    "Username             RID        LM hash                          NT hash"
                );
                for entry in &report.entries {
                    println!(
                        "{:<20} {:<10} {} {}",
                        entry.username, entry.rid, entry.lm_hash, entry.nt_hash
                    );
                    if let Some(diagnostic) = &entry.diagnostic {
                        println!("  diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsHibInfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_hibinfo(&image);
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(signature) = &report.signature {
                    println!("Signature: {signature}");
                }
                if let Some(value) = report.version {
                    println!("Version: {value}");
                }
                if let Some(value) = report.page_size {
                    println!("Page size: {value}");
                }
                if let Some(value) = &report.system_time {
                    println!("System time: {value}");
                }
                if let Some(value) = report.total_pages {
                    println!("Total pages: {value}");
                }
                if let Some(value) = report.first_table_page {
                    println!("First table page: {value}");
                }
                if let Some(value) = report.xpress_header_offset {
                    println!("Xpress header offset: 0x{value:x}");
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Evtlogs {
            image,
            max_records,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_evtlogs(&image, max_records)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Logs: {}, records: {}",
                    report.logs.len(),
                    report.records.len()
                );
                for record in &report.records {
                    println!(
                        "{} | {} | {} | {} | {} | {} | {}",
                        record.time_written_unix,
                        record.log_file,
                        record.computer,
                        record.source,
                        record.event_id,
                        record.event_type,
                        record.strings.join("; ")
                    );
                    if let Some(sid) = &record.user_sid {
                        println!("  SID: {sid}");
                    }
                }
                for log in &report.logs {
                    if let Some(diagnostic) = &log.diagnostic {
                        println!("{}: {diagnostic}", log.path);
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::Hpakinfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_hpak_info(&image);
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Sections: {}", report.sections.len());
                for (index, section) in report.sections.iter().enumerate() {
                    println!("[{index}] {} ({})", section.header, section.name);
                    println!(
                        "  compressed: {}, output bytes: {}, source: 0x{:x}+0x{:x}",
                        section.compressed,
                        section.declared_length,
                        section.payload_file_offset,
                        section.payload_length
                    );
                    if let Some(diagnostic) = &section.diagnostic {
                        println!("  diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::Hpakextract {
            image,
            output,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = export_hpak_physdump(&image, output)?;
            if json {
                emit(&report, true)?;
            } else {
                println!(
                    "Extracted {} bytes to {}",
                    report.bytes_written,
                    report.output_path.display()
                );
                println!("SHA-256: {}", report.sha256);
            }
        }
        Command::Vboxinfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_vbox_info(&image)?;
            print_vmcore_info(&report, json)?;
        }
        Command::Qemuinfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_qemu_info(&image)?;
            print_vmcore_info(&report, json)?;
        }
        Command::Vmwareinfo { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_vmware_info(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Magic: {}",
                    report
                        .magic
                        .map_or_else(|| "unknown".to_string(), |value| format!("0x{value:08x}"))
                );
                println!(
                    "Version: {}",
                    report
                        .version
                        .map_or_else(|| "unknown".to_string(), |value| value.to_string())
                );
                println!("Groups: {}", report.group_count);
                for group in &report.groups {
                    println!("[{}] tags at 0x{:x}", group.name, group.tags_offset);
                    for tag in &group.tags {
                        let indices = tag
                            .indices
                            .iter()
                            .map(|index| format!("[{index}]"))
                            .collect::<String>();
                        println!(
                            "  {}{} offset=0x{:x} size={} value={}",
                            tag.name,
                            indices,
                            tag.data_offset,
                            tag.data_memory_size,
                            tag.scalar_value.as_deref().unwrap_or("")
                        );
                    }
                }
                println!("Memory runs: {}", report.memory_runs.len());
                for run in &report.memory_runs {
                    println!(
                        "  physical 0x{:x} <- file 0x{:x}, {} bytes",
                        run.physical_start, run.file_offset, run.size
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsLsadump {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_lsadump(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("SYSTEM hive: {}", report.system_hive_status);
                println!("SECURITY hive: {}", report.security_hive_status);
                println!("Boot key: {}", report.bootkey_status);
                println!("LSA key: {}", report.lsa_key_status);
                println!("Secrets: {}", report.secrets_scanned);
                for secret in &report.secrets {
                    println!(
                        "{} [{}] {}",
                        secret.name, secret.status, secret.plaintext_hex
                    );
                    if let Some(diagnostic) = &secret.diagnostic {
                        println!("  diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsCachedump {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_cachedump(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("LSA prerequisite: {}", report.lsa_dump_status);
                println!("SECURITY Cache: {}", report.security_hive_status);
                println!("NL$KM: {}", report.nlkm_status);
                println!("Cached entries: {}", report.credentials_scanned);
                for entry in &report.credentials {
                    println!(
                        "{}\\{}\\{} {} [{}]",
                        entry.domain,
                        entry.domain_name,
                        entry.username,
                        entry.cached_hash,
                        entry.status
                    );
                    if let Some(diagnostic) = &entry.diagnostic {
                        println!("  diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPstree {
            image,
            pids,
            pdb,
            physical,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_process_tree_with_filters(
                &image,
                max_results,
                physical,
                pdb.as_deref(),
                &pids,
            )?;
            emit_process_tree(&report, json)?;
        }
        Command::WindowsCommandLines {
            image,
            pid,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                scan_windows_command_lines_with_pdb(&image, pid, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Page-frame source: {}", report.page_frame_source);
                println!("PID      Image name       Command line");
                for entry in &report.command_lines {
                    println!(
                        "{:<8} {:<16} {}",
                        entry.pid,
                        entry.image_name,
                        entry.command_line.as_deref().unwrap_or("<unavailable>")
                    );
                    if let Some(detail) = &entry.detail {
                        println!("  Detail: {detail}");
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsEnvars {
            image,
            pid,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_envars_with_pdb(&image, pid, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Page-frame source: {}", report.page_frame_source);
                println!("PID      Process          Variable                         Value");
                for entry in &report.variables {
                    println!(
                        "{:<8} {:<16} {:<31} {}",
                        entry.pid, entry.image_name, entry.name, entry.value
                    );
                }
                for process in report.processes.iter().filter(|process| {
                    process.status != "found" && process.status != "not_applicable"
                }) {
                    println!(
                        "PID {} {}: {}",
                        process.pid,
                        process.status,
                        process.detail.as_deref().unwrap_or("no detail")
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPrivileges {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_privileges(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "Complete process token reads: {}/{}",
                    report.complete_process_count, report.process_count
                );
                println!(
                    "PID      Process          Value Privilege                         Present Enabled Default Source"
                );
                for process in &report.processes {
                    if process.privileges.is_empty() {
                        println!(
                            "{:<8} {:<16} <{}: {}>",
                            process.pid,
                            process.image_name,
                            process.status,
                            process.diagnostic.as_deref().unwrap_or("no token data")
                        );
                        continue;
                    }
                    for privilege in &process.privileges {
                        println!(
                            "{:<8} {:<16} {:>5} {:<32} {:<7} {:<7} {:<7} {}",
                            process.pid,
                            process.image_name,
                            privilege.value,
                            privilege.name,
                            privilege.present,
                            privilege.enabled,
                            privilege.enabled_by_default,
                            process.privilege_source_file_offset.map_or_else(
                                || "unknown".to_string(),
                                |offset| format!("0x{offset:x}")
                            )
                        );
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSids {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_sids(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "Process rows: {}; SID rows: {}",
                    report.process_count, report.sid_count
                );
                println!(
                    "Profile-name resolution: {}",
                    report.profile_name_resolution_status
                );
                println!(
                    "Service-name resolution: {}",
                    report.service_name_resolution_status
                );
                println!(
                    "PID      Process          SID                                  Name                                             Attributes Flags Source offset"
                );
                for process in &report.processes {
                    if process.sids.is_empty() {
                        println!(
                            "{:<8} {:<16} <{}: {}>",
                            process.pid,
                            process.image_name,
                            process.status,
                            process.diagnostic.as_deref().unwrap_or("no SID data")
                        );
                    }
                    for sid in &process.sids {
                        println!(
                            "{:<8} {:<16} {:<34} {:<46} 0x{:08x} {:<50} {}",
                            process.pid,
                            process.image_name,
                            sid.sid,
                            sid.name.as_deref().unwrap_or("[unresolved]"),
                            sid.attributes,
                            sid.attribute_flags.join(","),
                            sid.source_file_offset.map_or_else(
                                || "unknown".to_string(),
                                |offset| format!("0x{offset:x}")
                            )
                        );
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsUserAssist {
            image,
            hive,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_userassist(&image, hive.as_deref(), max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Registry hives considered: {}", report.hives_considered);
                println!(
                    "Hive                         Run count Focus count Last updated                  Value"
                );
                for entry in &report.entries {
                    println!(
                        "{:<28} {:>10} {:>11} {:<28} {}",
                        entry.hive_name.as_deref().unwrap_or("[unnamed]"),
                        entry
                            .run_count
                            .map_or_else(|| "-".into(), |count| count.to_string()),
                        entry
                            .focus_count
                            .map_or_else(|| "-".into(), |count| count.to_string()),
                        entry.last_updated.as_deref().unwrap_or("-"),
                        entry.value_name
                    );
                }
                for check in &report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsShimcache {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_shimcache(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                if let Some(control_set) = &report.active_control_set {
                    println!("Active control set: {control_set}");
                }
                println!("Shimcache entries: {}", report.entries.len());
                println!("Last modified                  Path");
                for entry in &report.entries {
                    println!(
                        "{:<30} {}",
                        entry.last_modified.as_deref().unwrap_or("[unavailable]"),
                        entry.path.as_deref().unwrap_or("[unavailable]")
                    );
                }
                for check in report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsShimcacheMem {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_shimcache_mem(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Shimcache memory entries: {}", report.entries.len());
                println!("Last modified                  Path");
                for entry in &report.entries {
                    println!(
                        "{:<30} {}",
                        entry.last_modified.as_deref().unwrap_or("[unavailable]"),
                        entry.path.as_deref().unwrap_or("[unavailable]")
                    );
                }
                for check in report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsShellbags {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_shellbags(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Shellbag rows: {}", report.entries.len());
                println!(
                    "LastWrite                    File Name        Modified                     Path"
                );
                for entry in &report.entries {
                    println!(
                        "{:<28} {:<15} {:<28} {}",
                        entry
                            .registry_key_last_write
                            .as_deref()
                            .unwrap_or("[unavailable]"),
                        entry.file_name,
                        entry.modified.as_deref().unwrap_or("[unavailable]"),
                        entry.path.as_deref().unwrap_or("[unavailable]")
                    );
                }
                for check in report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsIehistory {
            image,
            max_results,
            include_deleted,
            include_redirected,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_iehistory_with_options(
                &image,
                max_results,
                include_deleted,
                include_redirected,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("IE cache records: {}", report.records.len());
                println!(
                    "PID  Type Process             Last accessed                  URL / title"
                );
                for record in &report.records {
                    println!(
                        "{:<4} {:<4} {:<19} {:016x} {}{}",
                        record.pid,
                        record.cache_type,
                        record.process_name,
                        record.last_accessed_filetime,
                        record.url,
                        record
                            .title
                            .as_ref()
                            .map_or_else(String::new, |title| format!(" | {title}"))
                    );
                }
                for check in &report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsCmdscan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_command_history(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsConsoles {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_consoles(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsModules {
            image,
            pid,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_modules_with_pdb(&image, pid, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "PID      Image name       Base               Size       Load Init Mem Source            Module                   Mapped path"
                );
                for module in &report.modules {
                    println!(
                        "{:<8} {:<16} 0x{:016x} 0x{:08x} {:<4} {:<4} {:<3} {:<16} {:<24} {}",
                        module.pid,
                        module.process_image_name,
                        module.dll_base,
                        module.size_of_image,
                        module.in_load_order,
                        module.in_initialization_order,
                        module.in_memory_order,
                        module.discovery_source,
                        module.base_name,
                        module.mapped_file_path.as_deref().unwrap_or("-")
                    );
                }
                for process in &report.processes {
                    if let Some(detail) = &process.detail {
                        println!("PID {} incomplete: {detail}", process.pid);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsInfo { image, pdb, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_info(&image, pdb.as_deref())?;
            emit(&report, json)?;
        }
        Command::WindowsDllDump {
            image,
            pid,
            base,
            regex,
            ignore_case,
            output_directory,
            max_results,
            json,
        } => {
            let base = base.as_deref().map(parse_file_offset).transpose()?;
            let image = MemoryImage::open(image)?;
            let report = scan_windows_dlldump(
                &image,
                pid,
                base,
                regex.as_deref(),
                ignore_case,
                output_directory,
                max_results,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "Modules discovered: {}; selected: {}; dumped: {}",
                    report.modules_discovered, report.modules_selected, report.dumped_count
                );
                println!("Output directory: {}", report.output_directory.display());
                for entry in &report.entries {
                    println!(
                        "PID {} {} base=0x{:016x} size=0x{:x} {}{}",
                        entry.pid,
                        entry.module_name,
                        entry.module_base,
                        entry.module_size,
                        entry.status,
                        entry.dump.as_ref().map_or_else(String::new, |dump| format!(
                            " -> {}",
                            dump.output_file.display()
                        ))
                    );
                    if let Some(diagnostic) = &entry.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsDumpCerts {
            image,
            pid,
            physical,
            output_directory,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_dumpcerts(
                &image,
                pid,
                physical,
                max_results,
                output_directory.as_deref(),
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Scan mode: {}", report.scan_mode);
                println!("Candidates: {}", report.entries.len());
                println!("Scanned bytes: {}", report.scanned_bytes);
                for entry in &report.entries {
                    println!(
                        "{} pid={} address={} file={} length={} sha256={}{}",
                        entry.certificate_type,
                        entry.pid.map_or_else(|| "-".into(), |v| v.to_string()),
                        entry
                            .physical_address
                            .or(entry.virtual_address)
                            .map_or_else(|| "unavailable".into(), |v| format!("0x{v:x}")),
                        entry
                            .file_offset
                            .map_or_else(|| "unavailable".into(), |v| format!("0x{v:x}")),
                        entry.length,
                        entry.sha256,
                        entry
                            .dump_path
                            .as_ref()
                            .map_or_else(String::new, |path| format!(" dump={}", path.display()))
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsMemoryRegions {
            image,
            pid,
            address,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let address = address.as_deref().map(parse_file_offset).transpose()?;
            let report = scan_windows_memory_regions_filtered(&image, pid, address, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                if let Some(address) = report.address_filter {
                    println!("Address filter: 0x{address:x}");
                }
                println!(
                    "PID      Image name       Start              End                Size       Protection                  Type              Parent"
                );
                for region in &report.regions {
                    println!(
                        "{:<8} {:<16} 0x{:016x} 0x{:016x} 0x{:08x} {:<27} {:<16} {}",
                        region.pid,
                        region.process_image_name,
                        region.start_address,
                        region.end_address,
                        region.size_bytes,
                        region.protection,
                        region.vad_type,
                        region
                            .parent_vad_node_virtual_address
                            .map_or_else(|| "-".to_string(), |parent| format!("0x{parent:x}"))
                    );
                }
                for process in &report.processes {
                    if let Some(detail) = &process.detail {
                        println!("PID {} incomplete: {detail}", process.pid);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsVadWalk {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_vad_walk(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "PID      Depth Process          Offset             Parent             Left               Right              Start              End                Tag"
                );
                for region in &report.regions {
                    let pointer = |value: Option<u64>| {
                        value.map_or_else(|| "-".to_string(), |address| format!("0x{address:016x}"))
                    };
                    println!(
                        "{:<8} {:>5} {:<16} 0x{:016x} {:<18} {:<18} {:<18} 0x{:016x} 0x{:016x} {}",
                        region.pid,
                        region
                            .tree_depth
                            .map_or_else(|| "?".into(), |depth| depth.to_string()),
                        region.process_image_name,
                        region.vad_node_virtual_address,
                        pointer(region.parent_vad_node_virtual_address),
                        pointer(region.left_child_virtual_address),
                        pointer(region.right_child_virtual_address),
                        region.start_address,
                        region.end_address,
                        region.vad_tag
                    );
                }
                for process in &report.processes {
                    if let Some(detail) = &process.detail {
                        println!("PID {} incomplete: {detail}", process.pid);
                    }
                }
                for check in &report.completed_checks {
                    println!("Check: {check}");
                }
            }
        }
        Command::WindowsMemmap {
            image,
            pid,
            max_results,
            dump_directory,
            max_dump_bytes_per_process,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = if let Some(directory) = dump_directory.as_deref() {
                scan_windows_memmap_with_dump(
                    &image,
                    pid,
                    max_results,
                    Some(directory),
                    max_dump_bytes_per_process,
                )?
            } else {
                scan_windows_memmap(&image, pid, max_results)?
            };
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Mapping source: {}", report.mapping_source);
                println!("Page-frame source: {}", report.page_frame_source);
                println!("Processes: {}", report.process_count);
                println!(
                    "Mappings: {} (physical={}, captured={}, unmapped={})",
                    report.mapping_count,
                    report.mapped_count,
                    report.captured_count,
                    report.unmapped_count
                );
                println!(
                    "PID      Image name       Virtual            Physical           Size       Transition  Image offset   Dump offset"
                );
                for mapping in &report.mappings {
                    println!(
                        "{:<8} {:<16} 0x{:016x} {} 0x{:x} {:<10} {} {}",
                        mapping.pid,
                        mapping.process_image_name,
                        mapping.virtual_address,
                        mapping
                            .physical_address
                            .map_or_else(|| "unmapped".into(), |value| format!("0x{value:016x}")),
                        mapping.page_size,
                        mapping.transition,
                        mapping
                            .image_file_offset
                            .map_or_else(|| "not-captured".into(), |value| format!("0x{value:x}")),
                        mapping
                            .dump_file_offset
                            .map_or_else(|| "-".into(), |value| format!("0x{value:x}"),)
                    );
                }
                for process in &report.processes {
                    if let Some(path) = &process.output_file {
                        println!(
                            "PID {} dump: {} ({} bytes, status={})",
                            process.pid,
                            path.display(),
                            process.bytes_written,
                            process.dump_status.unwrap_or("unknown")
                        );
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsStrings {
            image,
            strings_file,
            pid,
            min_chars,
            max_results,
            encoding,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = if let Some(strings_file) = strings_file {
                scan_windows_strings_file(&image, &strings_file, pid, max_results)?
            } else {
                let (ascii, utf16le) = encoding.string_flags();
                scan_windows_strings(&image, pid, min_chars, max_results, ascii, utf16le)?
            };
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Strings scanned: {}", report.scanned_string_count);
                println!("Strings attributed: {}", report.attributed_string_count);
                println!(
                    "String                  PID      Image             Virtual address     Text"
                );
                for row in &report.rows {
                    println!(
                        "0x{:016x}  {:<8} {:<16} {} {}",
                        row.physical_address.unwrap_or(row.file_offset),
                        row.process_id
                            .map_or_else(|| "-".into(), |pid| pid.to_string()),
                        row.process_name.as_deref().unwrap_or("-"),
                        row.virtual_address
                            .map_or_else(|| "-".into(), |va| format!("0x{va:016x}")),
                        row.text
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsVadDump {
            image,
            pid,
            start,
            output_directory,
            max_vad_size,
            json,
        } => {
            let start = parse_file_offset(&start)?;
            let image = MemoryImage::open(image)?;
            let report = dump_windows_vad(&image, pid, start, output_directory, max_vad_size)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for dump in &report.dumps {
                    println!(
                        "PID {} {} | VAD {:#x}-{:#x} | {} bytes | {} | SHA-256 {} | missing pages {}",
                        dump.pid,
                        dump.process_name,
                        dump.virtual_start,
                        dump.virtual_end,
                        dump.size_bytes,
                        dump.output_file.display(),
                        dump.sha256,
                        dump.missing_page_count
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsDumpFiles {
            image,
            output_directory,
            max_vads,
            max_vad_size,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                dump_windows_mapped_files(&image, output_directory, max_vads, max_vad_size)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Mapped file VADs: {}  Dumps written: {}",
                    report.mapped_vad_count, report.dump_count
                );
                for dump in report.dumps {
                    println!(
                        "PID {} {} | {} | VAD {:#x}-{:#x} | {} bytes | {} | missing pages {}",
                        dump.pid,
                        dump.process_name,
                        dump.mapped_file_name.as_deref().unwrap_or("unknown file"),
                        dump.virtual_start,
                        dump.virtual_end,
                        dump.size_bytes,
                        dump.output_file.display(),
                        dump.missing_page_count
                    );
                }
                println!(
                    "Cache sections: {} ({})  Cache dumps written: {}",
                    report.cache_sections_found,
                    report.cache_section_status,
                    report.cache_dump_count
                );
                for dump in report.cache_dumps {
                    println!(
                        "{} {} | file object {:#x} | {} bytes | {} resident pages, {} unavailable | SHA-256 {}",
                        dump.cache_kind,
                        dump.file_name.as_deref().unwrap_or("unnamed file"),
                        dump.file_object_virtual_address,
                        dump.declared_size,
                        dump.resident_pages_written,
                        dump.unavailable_pages,
                        dump.sha256
                    );
                    println!("  Output: {}", dump.output_file.display());
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsVadRegexScan {
            image,
            pattern,
            pid,
            max_region_bytes,
            context_limit,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_vad_regex(
                &image,
                pid,
                &pattern,
                max_region_bytes,
                context_limit,
                max_results,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Matches: {}", report.hit_count);
                for process in &report.processes {
                    for hit in &process.hits {
                        println!(
                            "PID {} ({}) 0x{:x}: {}",
                            process.pid, process.process_image_name, hit.virtual_address, hit.text
                        );
                    }
                    if let Some(diagnostic) = &process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsVadYaraScan {
            image,
            rule_file,
            pid,
            max_results,
            overlap,
            timeout_ms,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let source = std::fs::read_to_string(&rule_file)?;
            let report =
                scan_windows_vad_yara(&image, pid, &source, max_results, overlap, timeout_ms)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Rules: {}", report.rule_count);
                println!("Matches: {}", report.hit_count);
                for process in report.processes {
                    for hit in process.hits {
                        println!(
                            "PID {} ({}) created={} session={} threads={} rule={} namespace={} pattern={} VA=0x{:x} length={}",
                            process.pid,
                            process.process_image_name,
                            process.create_time.as_deref().unwrap_or("N/A"),
                            process
                                .session_id
                                .map_or_else(|| "N/A".to_string(), |id| id.to_string()),
                            process
                                .active_threads
                                .map_or_else(|| "N/A".to_string(), |count| count.to_string()),
                            hit.rule,
                            hit.namespace,
                            hit.pattern,
                            hit.virtual_address,
                            hit.match_length
                        );
                    }
                    if let Some(diagnostic) = process.diagnostic {
                        println!("PID {}: {diagnostic}", process.pid);
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSsdt {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_ssdt(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(base) = report.kernel_base {
                    println!("Kernel base: 0x{base:016x}");
                }
                if let Some(table) = report.service_table_address {
                    println!("KiServiceTable: 0x{table:016x}");
                }
                println!("Services: {}", report.service_count);
                println!("Index    Address            Module               Symbol");
                for entry in &report.entries {
                    println!(
                        "{:<8} 0x{:016x} {:<20} {}",
                        entry.service_index,
                        entry.address,
                        entry.module.as_deref().unwrap_or("unknown"),
                        entry.symbol.as_deref().unwrap_or("unknown")
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsUnloadedModules {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_unloaded_modules(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(base) = report.kernel_base {
                    println!("Kernel base: 0x{base:016x}");
                }
                if let Some(count) = report.reported_count {
                    println!("Reported count: {count}");
                }
                println!("Name                 Start              End                Current time");
                for module in &report.modules {
                    println!(
                        "{:<20} 0x{:016x} 0x{:016x} {}",
                        module.name, module.start_address, module.end_address, module.current_time
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsKpcrs {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_kpcrs(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(base) = report.kernel_base {
                    println!("Kernel base: 0x{base:016x}");
                }
                if let Some(count) = report.reported_processor_count {
                    println!("Processors: {count}");
                }
                println!("CPU      KPCR               PRCB               Current PRCB");
                for processor in &report.processors {
                    println!(
                        "{:<8} 0x{:016x} 0x{:016x} {}",
                        processor.processor_index,
                        processor.kpcr_address,
                        processor.prcb_address,
                        processor.current_prcb_address.map_or_else(
                            || "unavailable".to_string(),
                            |address| format!("0x{address:016x}")
                        )
                    );
                    println!(
                        "         KdVersionBlock={} IDT={} GDT={} PRCB.Number={} CurrentThread={} IdleThread={} NextThread={}",
                        format_optional_address(processor.kd_version_block),
                        format_optional_address(processor.idt_base),
                        format_optional_address(processor.gdt_base),
                        processor
                            .processor_number
                            .map_or_else(|| "unavailable".to_string(), |number| number.to_string()),
                        format_optional_address(processor.current_thread),
                        format_optional_address(processor.idle_thread),
                        format_optional_address(processor.next_thread),
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsTimers {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_timers(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Timers: {}", report.timers.len());
                println!(
                    "Timer table entries per CPU: {}",
                    report.timer_table_entries_per_cpu
                );
                for timer in &report.timers {
                    println!(
                        "CPU {} timer=0x{:016x} due={} period={}ms signaled={} DPC={} routine={} owner={} symbol={}",
                        timer.processor_index,
                        timer.timer_address,
                        timer.due_time_signed,
                        timer.period_ms,
                        timer.signaled_state,
                        timer
                            .dpc_address
                            .map_or_else(|| "-".to_string(), |address| format!("0x{address:016x}")),
                        timer
                            .deferred_routine
                            .map_or_else(|| "-".to_string(), |address| format!("0x{address:016x}")),
                        timer.module.as_deref().unwrap_or("unknown"),
                        timer.symbol.as_deref().unwrap_or("unknown"),
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSymlinkScan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_symlinks(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsMalfind {
            image,
            max_results,
            dump_directory,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                scan_windows_malfind_with_dump(&image, max_results, dump_directory.as_deref())?;
            emit(&report, json)?;
        }
        Command::WindowsNetwork {
            image,
            pid,
            max_results,
            json,
        }
        | Command::WindowsNetscan {
            image,
            pid,
            max_results,
            json,
        }
        | Command::WindowsNetstat {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_network(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                if report.active_tcp_table_status != "not_applicable" {
                    println!("Active TCP table: {}", report.active_tcp_table_status);
                    if let Some(detail) = &report.active_tcp_table_detail {
                        println!("Active TCP table detail: {detail}");
                    }
                    println!(
                        "Active address-object table: {}",
                        report.active_socket_table_status
                    );
                    if let Some(detail) = &report.active_socket_table_detail {
                        println!("Active address-object table detail: {detail}");
                    }
                }
                println!(
                    "Offset             Proto    Local Address                  Foreign Address      State            PID      Owner              Active table"
                );
                for endpoint in &report.endpoints {
                    println!(
                        "0x{:016x} {:<8} {:>21}:{:<5} {:>21}:{:<5} {:<16} {:<8} {:<18} {}",
                        endpoint.object_physical_address,
                        endpoint.protocol,
                        endpoint.local_address,
                        endpoint.local_port,
                        endpoint.foreign_address,
                        endpoint.foreign_port,
                        endpoint.state.unwrap_or(""),
                        endpoint
                            .pid
                            .map_or_else(|| "-".to_string(), |pid| pid.to_string()),
                        endpoint.process_name.as_deref().unwrap_or(""),
                        endpoint
                            .active_table_member
                            .map_or("-", |active| if active { "yes" } else { "no" })
                    );
                }
                println!(
                    "Pool tags: {}; candidate allocations: {}; rejected: {}",
                    report.scanned_pool_tags, report.pool_candidates, report.rejected_candidates
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsConnections {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_connections(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsConnscan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_connscan(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsKernelModules {
            image,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_kernel_modules_with_pdb(&image, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                if let Some(kdbg) = report.kdbg_kernel_virtual_address {
                    println!("KDBG: 0x{kdbg:016x}");
                }
                if let Some(list) = report.loaded_module_list {
                    println!("PsLoadedModuleList: 0x{list:016x} ({})", report.list_status);
                }
                println!("Base               Size       Driver");
                for module in &report.modules {
                    println!(
                        "0x{:016x} 0x{:08x} {}",
                        module.dll_base,
                        module.size_of_image,
                        module.base_name.as_deref().unwrap_or("<unnamed>")
                    );
                }
                for check in &report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsModscan {
            image,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_modscan(&image, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Pool-scanned module candidates: {}", report.modules.len());
                println!("Base               Size       Active-list Driver");
                for module in &report.modules {
                    println!(
                        "0x{:016x} 0x{:08x} {:<12} {}",
                        module.dll_base,
                        module.size_of_image,
                        if module.active_list_member {
                            "yes"
                        } else {
                            "no"
                        },
                        module.base_name.as_deref().unwrap_or("<unnamed>")
                    );
                }
                for check in &report.completed_checks {
                    println!("Check: {check}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsKdbgScan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_kdbgscan(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "KDBG candidates: {} found, {} mapped and validated",
                    report.candidates_scanned, report.candidates_validated
                );
                for candidate in &report.candidates {
                    println!(
                        "Physical {} (file {}) | Kernel 0x{:016x} | PsLoadedModuleList 0x{:016x} | {}",
                        candidate.physical_address.map_or_else(
                            || "unavailable".to_string(),
                            |address| format!("0x{address:x}")
                        ),
                        candidate.file_offset.map_or_else(
                            || "unavailable".to_string(),
                            |offset| format!("0x{offset:x}")
                        ),
                        candidate.kernel_base,
                        candidate.loaded_module_list,
                        if candidate.system_page_table_validated {
                            "validated"
                        } else {
                            "unvalidated"
                        }
                    );
                    for address in &candidate.virtual_addresses {
                        println!("  Virtual: 0x{address:016x}");
                    }
                    if let Some(diagnostic) = &candidate.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsIdtGdt { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_idt_gdt(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                if let Some(cpu) = report.cpu_number {
                    println!("CPU: {cpu}");
                }
                if let Some(base) = report.idt_base {
                    println!("IDT: 0x{base:08x} ({} entries)", report.idt_entries.len());
                    for entry in &report.idt_entries {
                        println!(
                            "  {:03x} selector=0x{:04x} handler=0x{:08x} type={} DPL={} present={} module={}",
                            entry.index,
                            entry.selector,
                            entry.handler_address,
                            entry.gate_type,
                            entry.dpl,
                            entry.present,
                            entry.module_name.as_deref().unwrap_or("unknown")
                        );
                    }
                }
                if let Some(base) = report.gdt_base {
                    println!("GDT: 0x{base:08x} ({} entries)", report.gdt_entries.len());
                    for entry in &report.gdt_entries {
                        println!(
                            "  selector=0x{:04x} base=0x{:08x} limit=0x{:08x} type={} DPL={} granularity={} present={}",
                            entry.selector,
                            entry.base,
                            entry.limit,
                            entry.descriptor_type,
                            entry.dpl,
                            entry.granularity,
                            entry.present
                        );
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsKernelModuleDump {
            image,
            base,
            output,
            json,
        } => {
            let base = parse_file_offset(&base)?;
            let image = MemoryImage::open(image)?;
            let report = dump_windows_kernel_module(&image, base, output)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Module: {}",
                    report.module_name.as_deref().unwrap_or("<unnamed>")
                );
                println!("Base: 0x{:x}", report.module_base);
                println!("Image size: {}", report.image_size);
                println!("Bytes written: {}", report.bytes_written);
                println!("Missing ranges: {}", report.missing_ranges.len());
                println!("Destination: {}", report.destination.display());
                println!("Manifest: {}", report.manifest_path.display());
                println!("SHA-256: {}", report.sha256);
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsPeDump {
            image,
            base,
            pid,
            output_directory,
            max_results,
            json,
        } => {
            let base = parse_file_offset(&base)?;
            let image = MemoryImage::open(image)?;
            let report = scan_windows_pe_dump(&image, base, pid, output_directory, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Base: 0x{:x}", report.image_base);
                for dump in &report.dumps {
                    println!(
                        "PID {} {} | {} | {} | SHA-256 {} | missing pages {}",
                        dump.pid,
                        dump.process_name,
                        dump.output_file.display(),
                        dump.pe_format,
                        dump.sha256,
                        dump.missing_page_count
                    );
                    println!("Manifest: {}", dump.manifest_file.display());
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Procdump {
            image,
            output_directory,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_procdump(&image, pid, output_directory, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Executables dumped: {}", report.dumps.len());
                for dump in &report.dumps {
                    println!(
                        "PID {} {} | {} | {} | SHA-256 {} | missing pages {}",
                        dump.pid,
                        dump.process_name,
                        dump.output_file.display(),
                        dump.pe_format,
                        dump.sha256,
                        dump.missing_page_count
                    );
                    println!("Manifest: {}", dump.manifest_file.display());
                }
                for process in &report.processes {
                    if let Some(diagnostic) = &process.diagnostic {
                        println!("PID {} {}: {diagnostic}", process.pid, process.process_name);
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::Notepad {
            image,
            max_candidates,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_notepad(&image, max_candidates)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Notepad processes: {}", report.processes.len());
                println!("Text candidates: {}", report.text_candidates.len());
                for candidate in &report.text_candidates {
                    println!(
                        "PID {} {} | heap entry 0x{:x} | {} bytes",
                        candidate.pid,
                        candidate.process_name,
                        candidate.heap_entry_address,
                        candidate.allocation_bytes
                    );
                    println!("{}", candidate.text);
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsPebMasquerade {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_peb_masquerade(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "PID {} {} | EPROCESS audit {:?} | PEB path {:?} | ImagePath spoofed {:?} | command line spoofed {:?}",
                        row.pid,
                        row.process_image_name,
                        row.eprocess_audit_image_path,
                        row.peb_image_path,
                        row.peb_image_path_spoofed,
                        row.peb_command_line_spoofed
                    );
                    for diagnostic in &row.diagnostics {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsHollowProcesses {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_hollow_processes(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "PID {} {} | PEB base {:?} | section base {:?} | executable VAD protection {:?}",
                        row.pid,
                        row.process_image_name,
                        row.peb_image_base,
                        row.section_base_address,
                        row.executable_vad_protection
                    );
                    for note in &row.notes {
                        println!("  Finding: {note}");
                    }
                    for diagnostic in &row.diagnostics {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
            }
        }
        Command::WindowsProcessGhosting {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_processghosting(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "PID {} {} base={:?} image_file={:?} file_object={:?} delete_pending={:?} delete_on_close={:?} path={:?} | {}",
                        row.process_id,
                        row.process_name,
                        row.section_base_address.or(row.vad_start_address),
                        row.vad_start_address
                            .is_none()
                            .then_some(row.image_file_pointer),
                        row.file_object_address,
                        row.delete_pending,
                        row.delete_on_close,
                        row.mapped_file_name,
                        row.reason
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsDriverObjects {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_driver_objects(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "File offset       Start              Size       Driver name / service key"
                );
                for driver in &report.drivers {
                    println!(
                        "0x{:012x} 0x{:016x} 0x{:08x} {} / {}",
                        driver.file_offset,
                        driver.driver_start,
                        driver.driver_size,
                        driver.driver_name.as_deref().unwrap_or("<unnamed>"),
                        driver.service_key_name.as_deref().unwrap_or("<unknown>")
                    );
                }
                println!(
                    "Pool tags: {}; candidates: {}; rejected: {}",
                    report.scanned_pool_tags, report.pool_candidates, report.rejected_candidates
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsDriverModule {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_driver_modules(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Driver objects: {}", report.driver_object_count);
                println!("Loaded modules: {}", report.linked_module_count);
                println!("Range matches: {}", report.matched_driver_count);
                println!("Driver       Module       DriverStart        Size       Service key");
                for row in &report.rows {
                    println!(
                        "{:<12} {:<12} 0x{:016x} 0x{:08x} {}",
                        row.object_name.as_deref().unwrap_or("[unnamed]"),
                        row.module_name.as_deref().unwrap_or("[unknown]"),
                        row.driver_start,
                        row.driver_size,
                        row.service_key_name.as_deref().unwrap_or("")
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsDeviceTree {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_device_tree(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Drivers: {} Devices: {} Attached devices: {}",
                    report.drivers_scanned, report.devices_scanned, report.attached_devices_scanned
                );
                for row in &report.rows {
                    println!(
                        "{}{} {:?} driver={} device={} name={} attached-driver={} type={}",
                        "  ".repeat(row.depth),
                        row.row_type,
                        row.driver_object_address
                            .map(|address| format!("0x{address:x}"))
                            .unwrap_or_else(|| "-".into()),
                        row.driver_name.as_deref().unwrap_or("-"),
                        row.device_object_address
                            .map(|address| format!("0x{address:x}"))
                            .unwrap_or_else(|| "-".into()),
                        row.device_name.as_deref().unwrap_or("-"),
                        row.attached_device_driver_name.as_deref().unwrap_or("-"),
                        row.device_type_name.unwrap_or("UNKNOWN")
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsDriverIrp {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_driver_irp(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Driver objects: {}", report.drivers_scanned);
                println!("Dispatch handlers: {}", report.handlers.len());
                println!(
                    "Offset             Driver              IRP                             Address           Module / symbol"
                );
                for handler in &report.handlers {
                    println!(
                        "0x{:016x} {:<19} {:<31} 0x{:016x} {}/{}",
                        handler.driver_object_file_offset,
                        handler.driver_name.as_deref().unwrap_or("<unnamed>"),
                        handler.major_function,
                        handler.handler_address,
                        handler.handler_module.as_deref().unwrap_or("<unknown>"),
                        handler.handler_symbol.as_deref().unwrap_or("<unknown>")
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsHandles {
            image,
            pid,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_handles_with_pdb(&image, pid, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "PID      Handle     Access     Type                 Object             Name"
                );
                for handle in &report.handles {
                    println!(
                        "{:<8} 0x{:08x} 0x{:08x} {:<20} 0x{:016x} {}",
                        handle.process_id,
                        handle.handle_value,
                        handle.granted_access,
                        handle.object_type,
                        handle.object_body_virtual_address,
                        handle.object_name.as_deref().unwrap_or("")
                    );
                }
                for process in &report.processes {
                    if let Some(diagnostic) = &process.diagnostic {
                        println!("PID {} {}: {diagnostic}", process.pid, process.status);
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsFiles {
            image,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_files_with_pdb(&image, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("File offset       Access  Name");
                for file in &report.files {
                    println!(
                        "0x{:012x}  {}  {}",
                        file.file_offset,
                        file.access,
                        file.file_name.as_deref().unwrap_or("<unknown>")
                    );
                }
                println!(
                    "Pool tags: {}; candidates: {}; rejected: {}",
                    report.scanned_pool_tags, report.pool_candidates, report.rejected_candidates
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsMftscan {
            image,
            max_results,
            include_resident_data,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_mft_with_options(&image, max_results, include_resident_data)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Records scanned: {}; valid: {}; rejected: {}",
                    report.records_scanned, report.valid_records, report.rejected_records
                );
                for row in &report.rows {
                    println!(
                        "{:#x} attr={:#x} rec={} {} {} {:?} created={:?} modified={:?} fixup={}",
                        row.record_file_offset,
                        row.attribute_file_offset,
                        row.record_number,
                        row.record_type,
                        row.attribute_type,
                        row.filename,
                        row.created_filetime,
                        row.modified_filetime,
                        row.fixup_status
                    );
                }
            }
        }
        Command::Timeliner {
            image,
            max_events,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_timeline(&image, max_events)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Events: {}", report.event_count);
                for event in &report.events {
                    println!(
                        "{}  {:?}  {}  {}",
                        event.timestamp_utc, event.event_type, event.source, event.description
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsThreads {
            image,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_threads_with_pdb(&image, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "Offset           PID     TID     Start Address     Create Time                Exit Time"
                );
                for thread in &report.threads {
                    println!(
                        "0x{:012x} {:>6} {:>6} 0x{:016x} {} {}",
                        thread.file_offset,
                        thread.process_id,
                        thread.thread_id,
                        thread.start_address,
                        if thread.create_time.is_empty() {
                            "-"
                        } else {
                            &thread.create_time
                        },
                        if thread.exit_time.is_empty() {
                            "-"
                        } else {
                            &thread.exit_time
                        }
                    );
                }
                println!(
                    "Pool tags: {}; candidates: {}; rejected: {}",
                    report.scanned_pool_tags, report.pool_candidates, report.rejected_candidates
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSuspendedThreads {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_suspended_threads(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for thread in &report.threads {
                    println!(
                        "PID {} {} TID {} suspend={} state={} start={:#x} win32_start={}",
                        thread.process_id,
                        thread.process_name,
                        thread.thread_id,
                        thread.suspend_count,
                        thread.thread_state,
                        thread.start_address,
                        thread
                            .win32_start_address
                            .map_or_else(|| "unknown".into(), |address| format!("{address:#x}"))
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsOrphanKernelThreads {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_orphan_kernel_threads(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "PID {} {} TID {} start={:#x} thread_offset={:#x}",
                        row.process_id,
                        row.process_name.as_deref().unwrap_or("<unknown>"),
                        row.thread_id,
                        row.start_address,
                        row.thread_file_offset
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsDebugRegisters {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_debugregisters(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "PID {} {} TID {} state={} DR7={:#x} DR0={:#x} DR1={:#x} DR2={:#x} DR3={:#x}",
                        row.process_id,
                        row.process_name,
                        row.thread_id,
                        row.thread_state,
                        row.dr7,
                        row.dr0,
                        row.dr1,
                        row.dr2,
                        row.dr3
                    );
                    for mapping in &row.file_backed_mappings {
                        println!(
                            "  {} {:#x} -> {} [{}]",
                            mapping.register,
                            mapping.address,
                            mapping.mapped_file_name,
                            mapping.vad_protection
                        );
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsSuspiciousThreads {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_suspicious_threads(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "PID {} {} TID {} {} {:#x} | VAD {:#x}-{:#x} {} {:?} | {}",
                        row.process_id,
                        row.process_name,
                        row.thread_id,
                        row.context,
                        row.start_address,
                        row.vad_start_address,
                        row.vad_end_address,
                        row.vad_protection,
                        row.vad_file_name,
                        row.reason
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsMutants {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_mutants(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Offset           Ptrs Handles Signal Owner Thread CID          Name");
                for mutant in &report.mutants {
                    println!(
                        "0x{:012x} {:>4} {:>7} {:>6} 0x{:016x} {:>12} {}",
                        mutant.file_offset,
                        mutant.pointer_count,
                        mutant.handle_count,
                        mutant.signal_state,
                        mutant.owner_thread,
                        mutant.cid.as_deref().unwrap_or(""),
                        mutant.name.as_deref().unwrap_or("")
                    );
                }
                println!(
                    "Pool tags: {}; candidates: {}; rejected: {}",
                    report.scanned_pool_tags, report.pool_candidates, report.rejected_candidates
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsRegistryHives {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_registry_hives(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Offset(P)       Virtual          Name");
                for hive in &report.hives {
                    println!(
                        "0x{:012x} 0x{:016x} {}",
                        hive.file_offset,
                        hive.virtual_address.unwrap_or(0),
                        hive.name.as_deref().unwrap_or("[no name]")
                    );
                }
                println!(
                    "Pool tags: {}; candidates: {}; rejected: {}",
                    report.scanned_pool_tags, report.pool_candidates, report.rejected_candidates
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsHiveList {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_registry_hivelist(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                print_windows_registry_hives_text(&report);
            }
        }
        Command::WindowsHiveScan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_registry_hivescan(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                print_windows_registry_hives_text(&report);
            }
        }
        Command::WindowsDumpRegistry {
            image,
            output_directory,
            hive_name,
            max_hives,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = dump_windows_registry_hives(
                &image,
                output_directory,
                hive_name.as_deref(),
                max_hives,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Layout: {}", report.selected_layout.unwrap_or("unknown"));
                println!(
                    "Hives dumped: {} / {}",
                    report.dumped_count, report.hive_count
                );
                println!("Output directory: {}", report.output_directory.display());
                for hive in &report.hives {
                    println!(
                        "{} | {} | {} bytes | {}",
                        hive.hive_name.as_deref().unwrap_or("[unnamed]"),
                        hive.status,
                        hive.bytes_written,
                        hive.output_path.as_ref().map_or_else(
                            || "[no output]".into(),
                            |path| path.display().to_string()
                        )
                    );
                    if let Some(diagnostic) = &hive.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsGetCellRoutine {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_getcellroutine(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "{} at 0x{:x} -> {:#x} | module {} | {:?}",
                        row.hive_name.as_deref().unwrap_or("[unknown hive]"),
                        row.hive_file_offset,
                        row.get_cell_routine,
                        row.module_name.as_deref().unwrap_or("[unmapped]"),
                        row.status
                    );
                    if let Some(diagnostic) = &row.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsRegistry {
            image,
            hive,
            key,
            max_results,
            max_depth,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_registry(
                &image,
                hive.as_deref(),
                key.as_deref(),
                max_results,
                max_depth,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Depth limit: {}; deeper keys remain: {}",
                    report.max_depth, report.depth_limited
                );
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                for key in &report.keys {
                    println!(
                        "\nHive: {}",
                        key.hive_name.as_deref().unwrap_or("[unknown]")
                    );
                    println!(
                        "Key: {} (cell 0x{:08x}; last_write_filetime={})",
                        key.path, key.cell_index, key.last_write_filetime
                    );
                    println!("Subkeys ({}):", key.subkeys_status);
                    for name in &key.subkeys {
                        println!("  {name}");
                    }
                    println!("Values ({}):", key.values_status);
                    for value in &key.values {
                        println!(
                            "  {} [{}] {}",
                            value.name,
                            value.type_name,
                            value
                                .data_display
                                .as_deref()
                                .or(value.data_hex.as_deref())
                                .unwrap_or("[unavailable]")
                        );
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsCertificates {
            image,
            max_results,
            output_directory,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                scan_windows_certificates(&image, max_results, output_directory.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for certificate in &report.certificates {
                    println!(
                        "{}\\{}\\{} | {} | {} bytes | SHA-256 {}{}",
                        certificate.certificate_path,
                        certificate.certificate_section,
                        certificate.certificate_id,
                        certificate
                            .certificate_name
                            .as_deref()
                            .unwrap_or("[no friendly name]"),
                        certificate
                            .certificate_size
                            .map(|size| size.to_string())
                            .unwrap_or_else(|| "?".into()),
                        certificate.sha256.as_deref().unwrap_or("[unavailable]"),
                        certificate
                            .dump_path
                            .as_deref()
                            .map(|path| format!(" | {path}"))
                            .unwrap_or_default()
                    );
                    if let Some(diagnostic) = &certificate.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsAmcache {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_amcache(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Amcache hives: {}", report.amcache_hives_found);
                println!("Registry status: {}", report.registry_status);
                for entry in &report.entries {
                    println!(
                        "{} {:<36} {} | {} | {}",
                        entry.entry_type,
                        entry.sha1_hash.as_deref().unwrap_or("-"),
                        entry.path.as_deref().unwrap_or("-"),
                        entry.product_name.as_deref().unwrap_or("-"),
                        entry.product_version.as_deref().unwrap_or("-")
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsScheduledTasks {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_scheduled_tasks(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Scheduled tasks: {}", report.tasks.len());
                for task in &report.tasks {
                    println!(
                        "{} | GUID {} | TaskCache record {}",
                        task.task_path,
                        task.guid.as_deref().unwrap_or("-"),
                        task.task_key_path
                    );
                    if let Some(principal) = &task.principal_id {
                        println!("  Principal: {principal}");
                    }
                    if let Some(display_name) = &task.display_name {
                        println!("  Display name: {display_name}");
                    }
                    for action in &task.actions {
                        println!(
                            "  Action [{}]: {} {}",
                            action.action_type,
                            action.action.as_deref().unwrap_or("-"),
                            action.arguments.as_deref().unwrap_or("")
                        );
                    }
                    for trigger in &task.triggers {
                        println!(
                            "  Trigger [{}]: enabled={:?} start={} end={}",
                            trigger.trigger_type,
                            trigger.enabled,
                            trigger.start_time.as_deref().unwrap_or("-"),
                            trigger.end_time.as_deref().unwrap_or("-")
                        );
                    }
                    if let Some(last_run) = &task.last_run_time {
                        println!("  Last run: {last_run}");
                    }
                    for diagnostic in &task.decode_diagnostics {
                        println!("  Decode diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSessions {
            image,
            pid,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_sessions(&image, pid, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Active process list: {}", report.active_list_status);
                println!("Environment extraction: {}", report.environment_status);
                for row in &report.rows {
                    println!(
                        "Session {:?} ({}) | PID {} {} | {}/{} | {}",
                        row.session_id,
                        row.session_type.as_deref().unwrap_or("unknown session"),
                        row.pid,
                        row.process_name,
                        row.user_domain.as_deref().unwrap_or(""),
                        row.user_name.as_deref().unwrap_or("unknown user"),
                        row.process_start_time
                            .as_deref()
                            .unwrap_or("unknown start time")
                    );
                    for diagnostic in &row.diagnostics {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsWindowStations {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_windowstations(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Layout: {}", report.selected_layout.unwrap_or("unknown"));
                println!(
                    "GUI PDB: {}",
                    report.gui_symbol_source.as_deref().unwrap_or("unavailable")
                );
                println!(
                    "Wind pool scan: {} ({} candidates)",
                    report.pool_scan_status, report.pool_candidates
                );
                for station in &report.stations {
                    println!(
                        "0x{:016x} session {} {}",
                        station.virtual_address, station.session_id, station.name
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsGahti { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_gahti(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Layout: {}", report.selected_layout.unwrap_or("unknown"));
                println!(
                    "GAHTI: {}",
                    report.table_virtual_address.map_or_else(
                        || "unavailable".into(),
                        |address| format!("0x{address:016x}")
                    )
                );
                println!(
                    "GUI PDB: {}",
                    report.gui_symbol_source.as_deref().unwrap_or("unavailable")
                );
                for entry in &report.entries {
                    println!(
                        "{:02} {:<20} tag={} destroy=0x{:016x} flags=0x{:02x}",
                        entry.type_index,
                        entry.handle_type,
                        entry.allocation_tag_text,
                        entry.destroy_routine,
                        entry.object_create_flags
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsUserHandles {
            image,
            handle_type,
            include_free,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_user_handles(
                &image,
                handle_type.as_deref(),
                include_free,
                max_results,
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Handles: {} of {}",
                    report.entries.len(),
                    report.handle_count
                );
                println!(
                    "SharedInfo: {}",
                    report.shared_info_address.map_or_else(
                        || "unavailable".into(),
                        |address| format!("0x{address:016x}")
                    )
                );
                println!(
                    "Handle table: {}",
                    report.handle_table_address.map_or_else(
                        || "unavailable".into(),
                        |address| format!("0x{address:016x}")
                    )
                );
                for entry in &report.entries {
                    println!(
                        "handle=0x{:08x} {:<20} object=0x{:016x} owner=0x{:016x} flags=0x{:02x}",
                        entry.handle_value,
                        entry.handle_type,
                        entry.object_address,
                        entry.owner_address,
                        entry.flags
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsClipboard {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_clipboard(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsGdiTimers {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_gdi_timers(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsEventHooks {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_event_hooks(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsMessageHooks {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_message_hooks(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsEditbox {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_editbox(&image, max_results)?;
            emit(&report, json)?;
        }
        Command::WindowsDesktops {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_desktops(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Desktop lists: {}", report.desktop_lists_status);
                println!("Unattributed GUI threads: {}", report.unattributed_threads);
                for row in &report.rows {
                    println!(
                        "0x{:016x} session {} {}\\{} | PID {} {}",
                        row.desktop_virtual_address,
                        row.session_id,
                        row.window_station,
                        row.desktop_name,
                        row.pid,
                        row.process_name
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsDeskScan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_deskscan(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Desk pool scan: {} ({} candidates)",
                    report.pool_scan_status, report.pool_candidates
                );
                for row in &report.rows {
                    println!(
                        "0x{:016x} session {} {}\\{} | PID {} {}",
                        row.desktop_virtual_address,
                        row.session_id,
                        row.window_station,
                        row.desktop_name,
                        row.pid
                            .map_or_else(|| "unknown".to_string(), |pid| pid.to_string()),
                        row.process_name.as_deref().unwrap_or("unknown process")
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsWindows {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_windows(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Window tree: {}", report.window_tree_status);
                println!("Unattributed windows: {}", report.unattributed_windows);
                for row in &report.rows {
                    println!(
                        "0x{:016x} session {} {}\\{} | PID {} {} | {}",
                        row.virtual_address,
                        row.session_id,
                        row.window_station,
                        row.desktop,
                        row.pid,
                        row.process_name,
                        row.title.as_deref().unwrap_or("<untitled>")
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsScreenshot {
            image,
            output_directory,
            max_desktops,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = dump_windows_screenshots(&image, &output_directory, max_desktops)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Screenshots written: {}", report.screenshots_written);
                for screenshot in report.screenshots {
                    println!(
                        "session {} {}\\{} [{}x{}] {}",
                        screenshot.session_id,
                        screenshot.window_station,
                        screenshot.desktop,
                        screenshot.width,
                        screenshot.height,
                        screenshot.output_path.display()
                    );
                    if let Some(diagnostic) = screenshot.diagnostic {
                        println!("  Diagnostic: {diagnostic}");
                    }
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsWinTree {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_wintree(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for row in &report.rows {
                    println!(
                        "{}{} [{}:{}] 0x{:016x}",
                        ".".repeat(row.tree_depth.min(64)),
                        row.title.as_deref().unwrap_or("<untitled>"),
                        row.process_name,
                        row.pid,
                        row.virtual_address
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsGuiSessions {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_gui_sessions(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Stations: {}", report.window_station_status);
                println!("Desktops: {}", report.desktop_status);
                for session in &report.sessions {
                    println!(
                        "Session {} | stations={} | desktops={} | desktop-thread owners={}",
                        session.session_id,
                        session.window_stations.join(", "),
                        session.desktops.join(", "),
                        session.processes.len()
                    );
                    for process in &session.processes {
                        println!("  PID {} {}", process.pid, process.process_name);
                    }
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Sockscan {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_sockscan(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Sockets: {}", report.sockets.len());
                for socket in &report.sockets {
                    println!(
                        "offset=0x{:x} pid={} {} {}:{} created={}",
                        socket.object_file_offset,
                        socket.pid,
                        socket.protocol,
                        socket.local_address,
                        socket.local_port,
                        socket.created_time_filetime.map_or_else(
                            || "unknown".to_string(),
                            |value| format!("FILETIME:{value}")
                        )
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
            }
        }
        Command::WindowsJoblinks {
            image,
            pid,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_joblinks_with_pdb(&image, pid, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Jobs found: {}", report.jobs_found);
                println!("Active process list: {}", report.active_list_status);
                for row in &report.rows {
                    println!(
                        "{} | PID {} {} | parent {} | Job 0x{:x} | session {:?} | list {}",
                        row.row_type,
                        row.pid,
                        row.image_name,
                        row.parent_pid,
                        row.job_address,
                        row.job_session_id,
                        row.list_status
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsCallbacks {
            image,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_callbacks_with_pdb(&image, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Callbacks found: {}", report.callbacks.len());
                println!(
                    "Pool scan: {} tags, {} candidates, {} rejected",
                    report.scanned_pool_tags,
                    report.pool_candidates,
                    report.rejected_pool_candidates
                );
                for callback in &report.callbacks {
                    println!(
                        "{} | 0x{:x} | {}!{} | {} | file {:?} | physical {:?}",
                        callback.callback_type,
                        callback.callback_address,
                        callback.module.as_deref().unwrap_or("unknown module"),
                        callback.symbol.as_deref().unwrap_or("unknown symbol"),
                        callback.detail.as_deref().unwrap_or("-"),
                        callback.source_file_offset,
                        callback.source_physical_address
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsAuditpol { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_auditpol(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Registry scan status: {}", report.registry_scan_status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                for policy in &report.policies {
                    println!(
                        "\nHive: {}",
                        policy.hive_name.as_deref().unwrap_or("[unknown]")
                    );
                    println!(
                        "Key: {} (cell 0x{:08x})",
                        policy.registry_key_path, policy.registry_key_cell_index
                    );
                    if let Some(enabled) = policy.enabled {
                        println!("Auditing: {}", if enabled { "Enabled" } else { "Disabled" });
                    }
                    println!("Category                 Mode                 Code");
                    for setting in &policy.settings {
                        println!(
                            "{:<24} {:<20} 0x{:04x}",
                            setting.name, setting.audit_mode, setting.code
                        );
                    }
                    println!("Policy status: {}", policy.status);
                    if !policy.trailing_data_hex.is_empty() {
                        println!(
                            "Trailing policy bytes: {}",
                            policy.trailing_data_hex.len() / 2
                        );
                    }
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsShutdownTime { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_shutdown_time(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Registry scan status: {}", report.registry_scan_status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                if let Some(shutdown) = &report.shutdown {
                    println!(
                        "Hive: {}",
                        shutdown.hive_name.as_deref().unwrap_or("[unknown]")
                    );
                    println!(
                        "Key: {} (cell 0x{:08x})",
                        shutdown.registry_key_path, shutdown.registry_key_cell_index
                    );
                    println!(
                        "Active control set: {} ({})",
                        shutdown.active_control_set, shutdown.control_set_source
                    );
                    println!("Key last updated: {}", shutdown.registry_key_last_write);
                    println!(
                        "ShutdownTime: {}",
                        shutdown.shutdown_time.as_deref().unwrap_or("unavailable")
                    );
                    println!("Raw value: {}", shutdown.raw_data_hex);
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsAtoms {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_atoms(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!("Table offset      Entry VA          Atom  Refs HIndex Pin Name");
                for atom in &report.atoms {
                    println!(
                        "0x{:012x} 0x{:016x} 0x{:04x} {:>5} {:>6} {:>3} {}",
                        atom.table_file_offset,
                        atom.entry_virtual_address,
                        atom.atom_id,
                        atom.reference_count,
                        atom.handle_index,
                        u8::from(atom.pinned),
                        atom.name
                    );
                }
                println!(
                    "Tables: {}; pool tags: {}; unreadable entries: {}; truncated: {}",
                    report.tables_scanned,
                    report.scanned_pool_tags,
                    report.unreadable_entries,
                    report.truncated
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsBigPools {
            image,
            tags,
            pdb,
            include_free,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_bigpools_with_pdb(
                &image,
                &tags,
                include_free,
                max_results,
                pdb.as_deref(),
            )?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(base) = report.kernel_base {
                    println!("Kernel base: 0x{base:016x}");
                }
                if let Some(count) = report.reported_entry_count {
                    println!("Reported table entries: {count}");
                }
                println!("Allocation           Tag  Pool type  Bytes      Status");
                for entry in &report.entries {
                    println!(
                        "0x{:016x} {:<4} {:<10} 0x{:x} {}",
                        entry.allocation_address,
                        entry.tag,
                        entry
                            .pool_type
                            .map_or_else(|| "unknown".to_string(), |value| value.to_string()),
                        entry.number_of_bytes,
                        entry.status
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::BigPagePools {
            image,
            tags,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report =
                scan_windows_bigpools_with_pdb(&image, &tags, true, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(base) = report.kernel_base {
                    println!("Kernel base: 0x{base:016x}");
                }
                println!(
                    "Allocated and freed big-pool entries: {}",
                    report.entries.len()
                );
                println!("Allocation           Tag  Pool type  Bytes      Status");
                for entry in &report.entries {
                    println!(
                        "0x{:016x} {:<4} {:<10} 0x{:x} {}",
                        entry.allocation_address,
                        entry.tag,
                        entry.pool_type.map_or_else(
                            || "unknown".to_string(),
                            |pool_type| pool_type.to_string()
                        ),
                        entry.number_of_bytes,
                        entry.status
                    );
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsObHeaderCookie { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_ob_header_cookie(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(cookie) = report.cookie {
                    println!("ObHeaderCookie: 0x{cookie:02x}");
                }
                if let Some(address) = report.cookie_address {
                    println!("Address: 0x{address:016x}");
                }
                if let Some(base) = report.kernel_base {
                    println!("Kernel base: 0x{base:016x}");
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsBiosKbd { image, json } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_bios_keyboard(&image)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("BDA address: 0x{:x}", report.physical_state_address);
                println!(
                    "Shift flags: {:02x} {:02x} {:02x}",
                    report.shift_flags[0], report.shift_flags[1], report.shift_flags[2]
                );
                for key in &report.keys {
                    println!(
                        "{} (0x{:02x}) scan=0x{:02x} physical=0x{:x}",
                        key.character, key.ascii_code, key.scan_code, key.physical_address
                    );
                }
                for diagnostic in report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsMbrScan {
            image,
            max_candidates,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_mbrs(&image, max_candidates)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Candidates: {}", report.candidates.len());
                for candidate in &report.candidates {
                    println!(
                        "MBR file={} physical={} disk_signature=0x{:08x} sha256={}",
                        candidate.mbr_file_offset.map_or_else(
                            || "unknown".to_string(),
                            |offset| format!("0x{offset:x}")
                        ),
                        candidate.mbr_physical_address.map_or_else(
                            || "unknown".to_string(),
                            |address| format!("0x{address:x}")
                        ),
                        candidate.disk_signature,
                        candidate.mbr_sha256
                    );
                    for partition in &candidate.partitions {
                        println!(
                            "  partition={} bootable={} type=0x{:02x} ({}) start_lba={} sectors={}",
                            partition.index,
                            partition.bootable,
                            partition.partition_type,
                            partition.partition_type_name.unwrap_or("unknown"),
                            partition.starting_lba,
                            partition.sector_count
                        );
                    }
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSymbols { image, pdb, json } => {
            let image = MemoryImage::open(image)?;
            let report = inspect_windows_symbols(&image, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                for record in &report.records {
                    println!(
                        "PDB: {} GUID={} age={} key={} offset=0x{:x}",
                        record.pdb_path,
                        record.guid,
                        record.age,
                        record.symbol_server_key,
                        record.file_offset
                    );
                }
                if report.truncated {
                    println!(
                        "Records: showing {} of {} distinct identities",
                        report.records.len(),
                        report.records_total
                    );
                }
                if let Some(verification) = &report.verification {
                    println!(
                        "Verification: matches={} GUID={} PDB age={} original age={:?} machine={} ({})",
                        verification.matches_image,
                        verification.pdb_guid,
                        verification.pdb_information_age,
                        verification.pdb_original_age,
                        verification.machine_type,
                        verification.diagnostic
                    );
                }
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsServices {
            image,
            pdb,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_services_with_pdb(&image, max_results, pdb.as_deref())?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                if let Some(layout) = report.selected_layout {
                    println!("Layout: {layout}");
                }
                println!(
                    "Offset           Order Start               State                  Type                          Service"
                );
                for service in &report.services {
                    println!(
                        "0x{:012x} {:>5} {:<20} {:<22} {:<30} {}",
                        service.virtual_address,
                        service.order,
                        service.start_type_name,
                        service.state_name,
                        service.service_type_name,
                        service.service_name
                    );
                }
                println!(
                    "Registry services: status={} active_control_set={} count={}",
                    report.registry_service_status,
                    report.active_control_set.as_deref().unwrap_or("unknown"),
                    report.registry_services.len()
                );
                for service in &report.registry_services {
                    println!(
                        "  {} start={:?} type={:?} image_path={} service_dll={}",
                        service.service_name,
                        service.start_type,
                        service.service_type,
                        service.image_path.as_deref().unwrap_or("-"),
                        service.service_dll.as_deref().unwrap_or("-")
                    );
                }
                for check in &report.registry_service_checks {
                    println!("Registry check: {check}");
                }
                println!(
                    "Scanned tags: {}; candidate records: {}; rejected: {}",
                    report.scanned_tags, report.candidate_records, report.rejected_candidates
                );
                for limitation in report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsServiceSids {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_service_sids(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!(
                    "Active control set: {}",
                    report.active_control_set.as_deref().unwrap_or("unknown")
                );
                println!("Registry coverage: {}", report.registry_service_status);
                println!("SID               Service");
                for service in &report.service_sids {
                    println!("{:<19} {}", service.sid, service.service_name);
                }
                for diagnostic in &report.diagnostics {
                    println!("Diagnostic: {diagnostic}");
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::WindowsSvcDiff {
            image,
            max_results,
            json,
        } => {
            let image = MemoryImage::open(image)?;
            let report = scan_windows_svc_diff(&image, max_results)?;
            if json {
                emit(&report, true)?;
            } else {
                println!("Status: {}", report.status);
                println!("Matched services: {}", report.matched_service_count);
                println!("Memory only: {}", report.memory_only.len());
                println!("Registry only: {}", report.registry_only.len());
                println!("Configuration mismatches: {}", report.mismatches.len());
                for service in &report.memory_only {
                    println!("Memory-only service: {}", service.service_name);
                }
                for service in &report.registry_only {
                    println!("Registry-only service: {}", service.service_name);
                }
                for mismatch in &report.mismatches {
                    println!(
                        "Mismatch: {} fields={}",
                        mismatch.service_name,
                        mismatch.differing_fields.join(",")
                    );
                }
                for limitation in &report.limitations {
                    println!("Limitation: {limitation}");
                }
            }
        }
        Command::Plugins { json } => emit(&registry(), json)?,
        Command::Mcp => mcp::serve_stdio()?,
    }
    Ok(())
}

fn parse_file_offset(value: &str) -> Result<u64> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(value.parse()?)
    }
}

fn display_version(value: Option<u16>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}

fn format_optional_address(value: Option<u64>) -> String {
    value.map_or_else(
        || "unavailable".to_string(),
        |address| format!("0x{address:016x}"),
    )
}

fn endpoint(address: Option<&str>, port: Option<&str>) -> String {
    match (address, port) {
        (Some(address), Some(port)) if address.contains(':') => format!("[{address}]:{port}"),
        (Some(address), Some(port)) => format!("{address}:{port}"),
        (Some(address), None) => address.to_string(),
        (None, _) => "-".into(),
    }
}

fn emit<T: Serialize>(value: &T, _json: bool) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn print_windows_registry_hives_text(report: &WindowsRegistryHiveResult) {
    println!("Status: {}", report.status);
    if let Some(layout) = report.selected_layout {
        println!("Layout: {layout}");
    }
    println!("Offset(P)       Virtual          Name");
    for hive in &report.hives {
        println!(
            "0x{:012x} 0x{:016x} {} active={:?}",
            hive.file_offset,
            hive.virtual_address.unwrap_or(0),
            hive.name.as_deref().unwrap_or("[no name]"),
            hive.active_list_member
        );
    }
    println!(
        "Pool tags: {}; candidates: {}; rejected: {}",
        report.scanned_pool_tags, report.pool_candidates, report.rejected_candidates
    );
    for diagnostic in &report.completed_checks {
        println!("Check: {diagnostic}");
    }
    for limitation in &report.limitations {
        println!("Limitation: {limitation}");
    }
}

fn print_vmcore_info(report: &mae::vmcore_info::VmCoreInfoResult, json: bool) -> Result<()> {
    if json {
        emit(report, true)?;
    } else {
        println!("Status: {}", report.status);
        println!("Core type: {}", report.core_type);
        println!("ELF class: {}", report.elf_class.unwrap_or("unknown"));
        if let Some(machine) = report.machine {
            println!("Machine: 0x{machine:x}");
        }
        if let Some(name) = &report.note_name {
            println!(
                "Note: {name} (type {})",
                report.note_type.unwrap_or_default()
            );
        }
        if let Some(magic) = report.format_magic {
            println!("Format magic: 0x{magic:08x}");
        }
        if let Some(version) = &report.virtualbox_version {
            println!(
                "VirtualBox: {version} (revision {})",
                report.virtualbox_revision.unwrap_or_default()
            );
            println!("CPUs: {}", report.cpu_count.unwrap_or_default());
        }
        println!("Memory runs: {}", report.runs.len());
        for run in &report.runs {
            println!(
                "  physical 0x{:x} <- file 0x{:x}, {} bytes",
                run.physical_start, run.file_offset, run.size
            );
        }
        for diagnostic in &report.diagnostics {
            println!("Diagnostic: {diagnostic}");
        }
    }
    Ok(())
}

fn emit_process_tree(report: &ProcessTreeResult, json: bool) -> Result<()> {
    if json {
        return emit(report, true);
    }
    println!("Status: {}", report.status);
    println!("OS: {}", report.operating_system);
    println!("Processes: {}", report.entry_count);
    for entry in &report.entries {
        let active = entry
            .active_list_member
            .map_or_else(|| "unknown".to_string(), |value| value.to_string());
        let offset = entry
            .kernel_virtual_address
            .or(entry.file_offset)
            .map_or_else(|| "unavailable".to_string(), |value| format!("0x{value:x}"));
        println!(
            "{}{} pid={}{} ppid={} pgid={} uid={} gid={} offset={} active={} threads={} handles={} session={} wow64={} create_time={} exit_time={} audit={} cmd={:?} path={:?}{}",
            "  ".repeat(entry.level),
            entry.name,
            entry.pid,
            entry
                .tid
                .map(|tid| format!(" tid={tid}"))
                .unwrap_or_default(),
            entry
                .parent_pid
                .map_or_else(|| "unknown".to_string(), |pid| pid.to_string()),
            entry
                .process_group_id
                .map_or_else(|| "unavailable".to_string(), |pid| pid.to_string()),
            entry
                .user_id
                .map_or_else(|| "unavailable".to_string(), |uid| uid.to_string()),
            entry
                .group_id
                .map_or_else(|| "unavailable".to_string(), |gid| gid.to_string()),
            offset,
            active,
            entry
                .threads
                .map_or_else(|| "unavailable".to_string(), |value| value.to_string()),
            entry
                .handles
                .map_or_else(|| "unavailable".to_string(), |value| value.to_string()),
            entry
                .session_id
                .map_or_else(|| "unavailable".to_string(), |value| value.to_string()),
            entry
                .wow64
                .map_or_else(|| "unavailable".to_string(), |value| value.to_string()),
            entry.create_time.as_deref().unwrap_or("unavailable"),
            entry.exit_time.as_deref().unwrap_or("unavailable"),
            entry.audit_path.as_deref().unwrap_or("unavailable"),
            entry.command_line.as_deref().unwrap_or("unavailable"),
            entry.image_path.as_deref().unwrap_or("unavailable"),
            entry
                .kernel_virtual_address
                .map(|address| format!(" kernel_va=0x{address:x}"))
                .unwrap_or_default()
        );
    }
    for limitation in &report.limitations {
        println!("Limitation: {limitation}");
    }
    Ok(())
}
