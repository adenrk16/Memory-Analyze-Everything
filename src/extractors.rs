use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct ExtractorDescriptor {
    pub id: &'static str,
    pub description: &'static str,
    pub state: ExtractorState,
    pub limitations: &'static str,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractorState {
    Implemented,
    Planned,
}

pub fn registry() -> Vec<ExtractorDescriptor> {
    vec![
        ExtractorDescriptor {
            id: "image_inspect",
            description: "Identify memory-image containers and map their available physical-memory ranges.",
            state: ExtractorState::Implemented,
            limitations: "Maps little-endian LiME, ELF core, Windows full dumps, x86/x64 Windows bitmap dumps, and VMware .vmem images with sibling .vmsn/.vmss metadata. A .vmem without metadata remains byte-scannable without physical addresses; unknown formats are treated as raw bytes. Other container types are unsupported.",
        },
        ExtractorDescriptor {
            id: "os_markers",
            description: "Scan for kernel-specific Linux, Windows, and Darwin marker strings.",
            state: ExtractorState::Implemented,
            limitations: "Heuristic family identification only; does not identify an exact build or profile.",
        },
        ExtractorDescriptor {
            id: "memory_search",
            description: "Search exact ASCII and UTF-16LE strings and report file offsets.",
            state: ExtractorState::Implemented,
            limitations: "Exact byte representation only; encrypted or transformed strings are not found.",
        },
        ExtractorDescriptor {
            id: "memory_strings",
            description: "Extract bounded printable ASCII and UTF-16LE strings.",
            state: ExtractorState::Implemented,
            limitations: "Only printable strings are returned; output limit may stop the scan early.",
        },
        ExtractorDescriptor {
            id: "linux_banner",
            description: "Recover Linux kernel version banner strings without symbols.",
            state: ExtractorState::Implemented,
            limitations: "Searches for the exact ASCII Linux banner prefix; no virtual-address translation.",
        },
        ExtractorDescriptor {
            id: "processes",
            description: "Find Windows EPROCESS and Linux task_struct candidates, recover profile-described Linux user/group IDs and capability sets, and cross-check active-list membership when supported structures resolve.",
            state: ExtractorState::Implemented,
            limitations: "Windows uses fixed Windows 7 SP1 x64 and XP SP3 x86 layouts or AMD64 layouts derived from a matching verified kernel PDB; PDB active-list membership requires a validated kernel base, System page tables, and PsActiveProcessHead evidence, using KDBG when present or the in-memory PE CodeView identity for supported raw images. Linux uses exact-release DWARF or exact-banner ISF profiles. Linux credential IDs are raw kernel IDs without user-namespace translation; capability sets are decoded only when exact profile field widths are available. Candidate scans may include stale records, and hidden-process coverage is not complete.",
        },
        ExtractorDescriptor {
            id: "windows_pstree",
            description: "Render recovered Windows EPROCESS candidates as a parent/child tree.",
            state: ExtractorState::Implemented,
            limitations: "Uses the supported Windows process scanner. Duplicate PIDs, missing parents, candidate truncation, and uncertain active-list membership remain visible in diagnostics; tree membership does not prove process execution or hide stale EPROCESS candidates.",
        },
        ExtractorDescriptor {
            id: "linux_pstree",
            description: "Render recovered Linux process leaders as a parent/child tree.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release process candidates and their recovered real-parent PID. Threads are omitted to match the default Volatility 3 pstree view. Missing parents, duplicate PIDs, cycles, candidate truncation, and uncertain active-task membership remain visible in diagnostics.",
        },
        ExtractorDescriptor {
            id: "macos_pstree",
            description: "Render recovered macOS allproc records as a parent/child tree.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-banner ISF-backed allproc result. Missing parents, duplicate PIDs, cycles, incomplete list reads, and result bounds remain visible; the initial profile path is validated on Mavericks 10.9.3 x64.",
        },
        ExtractorDescriptor {
            id: "linux_process_memory",
            description: "Read Linux process arguments and environment from mm_struct user-memory ranges.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release local DWARF or exact-banner ISF layouts and x86/x86_64 page tables; Linux x86_64 paging uses the runtime ELF VMCOREINFO flag or an exact recovered task-address-to-physical mapping, wider user addresses identify LA57 when the flag is absent, and unresolved low-address mode remains incomplete. Absent pages remain incomplete, kernel threads are not applicable, and buffers are capped at 1 MiB.",
        },
        ExtractorDescriptor {
            id: "macos_processes",
            description: "Walk the macOS kernel allproc list using a matching ISF and captured x86_64 page tables.",
            state: ExtractorState::Implemented,
            limitations: "Validated for Mavericks 10.9.3 x64. MAE matches installed ISFs by their exact embedded Darwin banner and can download the official Volatility Foundation macOS symbol pack, pinned by SHA-256, when no local match exists. Other macOS releases, loaded modules, and additional kernel artifacts are not yet corpus-validated. A malformed or unreadable list remains incomplete.",
        },
        ExtractorDescriptor {
            id: "macos_process_arguments",
            description: "Recover process argument strings through profile-described macOS x86_64 task page tables.",
            state: ExtractorState::Implemented,
            limitations: "Validated for Mavericks 10.9.3 x64 against Volatility 2 mac_psaux for processes in the allproc list. Only 64-bit user page tables are supported; unavailable pages, unsupported mappings, exited tasks outside allproc, malformed strings, and result bounds are reported rather than treated as empty arguments.",
        },
        ExtractorDescriptor {
            id: "macos_process_environment",
            description: "Recover initial macOS process environment strings from profile-described user-stack memory.",
            state: ExtractorState::Implemented,
            limitations: "Validated on Mavericks 10.9.3 x64 against Volatility 2 mac_psenv: 50 active-process rows match exactly, while other populated rows can differ because Volatility may read runtime dynamic values and MAE reports the initial stack. This path does not scan runtime changes or shell-specific Bash variable tables. Only 64-bit user page tables are supported, and missing pages remain unavailable.",
        },
        ExtractorDescriptor {
            id: "macos_memory_regions",
            description: "Enumerate profile-described macOS vm_map ranges, protections, offsets, and sharing flags for active processes.",
            state: ExtractorState::Implemented,
            limitations: "Validated on Mavericks 10.9.3 x64. It reports map metadata and does not assert that all mapped pages are resident or provide backing-file paths. Malformed entry links and mismatched header counts preserve readable entries with incomplete status.",
        },
        ExtractorDescriptor {
            id: "macos_dyld_maps",
            description: "Read loader-reported macOS image load addresses and paths from profile-selected task page tables.",
            state: ExtractorState::Implemented,
            limitations: "Validated against Volatility 2 mac_dyld_maps on Mavericks 10.9.3 x64. It decodes the versioned 64-bit dyld image-info structures found in that capture. Missing pages, invalid array entries, malformed paths, and declared-count mismatches remain incomplete; loader metadata does not establish residency or continued execution.",
        },
        ExtractorDescriptor {
            id: "macos_network",
            description: "Recover global TCP, UDP, and raw PCB endpoint records from profile-described macOS kernel tables.",
            state: ExtractorState::Implemented,
            limitations: "Validated on Mavericks 10.9.3 x64 against Volatility 2 mac_network_conns. It follows kernel PCB lists and hash buckets and does not identify the owning process; stale records and damaged buckets remain possible and are reported incomplete.",
        },
        ExtractorDescriptor {
            id: "macos_dmesg",
            description: "Recover the XNU circular kernel message buffer through the exact-banner macOS ISF.",
            state: ExtractorState::Implemented,
            limitations: "Reads msgbufp, msg_size, msg_bufx, and msg_bufc through captured x86_64 kernel page tables. The buffer is capped at 16 MiB and output lines are bounded. The currently available symbol profile describes this field path for Mavericks 10.9.3 x64; other Darwin layouts are unverified. Buffer contents may have wrapped and older messages may have been overwritten.",
        },
        ExtractorDescriptor {
            id: "macos_ifconfig",
            description: "Recover macOS network interface names, flags, link addresses, and IPv4/IPv6 addresses.",
            state: ExtractorState::Implemented,
            limitations: "Walks the profile-described ifnet and ifaddr queues using the exact-banner kernel ISF. The current profile layouts describe Mavericks 10.9.3 x64; other Darwin versions remain unverified, and malformed or unreadable links produce incomplete results.",
        },
        ExtractorDescriptor {
            id: "linux_bash_history",
            description: "Recover timestamped Bash history entries from validated process heap records.",
            state: ExtractorState::Implemented,
            limitations: "Scans process leaders named bash using the exact-release profile, mm_struct start_brk..brk heap range, and x86/x86_64 process page tables. Requires both a readable #timestamp string and a heap history-entry pointer to it. Heaps are capped at 64 MiB; missing pages remain incomplete. Other shells and history records outside this heap are not covered, and a recovered command does not prove successful completion.",
        },
        ExtractorDescriptor {
            id: "linux_bash_hash",
            description: "Recover Bash command-to-executable hash-table entries from process heaps.",
            state: ExtractorState::Implemented,
            limitations: "Uses the same exact-profile process heap and x86/x86_64 page-table support as linux_bash_history. Hash tables and chains are structurally validated and bounded; missing heap pages remain incomplete. This captures Bash command resolution state and does not establish that commands were executed successfully.",
        },
        ExtractorDescriptor {
            id: "linux_boottime",
            description: "Recover Linux system boot time from profile-described timekeeper offsets.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports x86_64 exact-release ISFs with a relocated tk_core symbol and signed 64-bit offs_real/offs_boot fields. It reports distinct time namespaces only when the task and time_namespace layouts are available; image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_kthreads",
            description: "Recover Linux kernel-thread candidates and profile-described kthread handler addresses.",
            state: ExtractorState::Implemented,
            limitations: "Currently uses x86_64 exact-release ISFs with task_struct.mm and kthread.threadfn layouts. Module and symbol names are not resolved; candidate versus active-list membership is reported, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_kallsyms",
            description: "Enumerate core kernel symbols from Linux compressed kallsyms tables.",
            state: ExtractorState::Implemented,
            limitations: "Currently reads core symbols only from x86_64 exact-release ISFs. Module, BPF, and ftrace symbols and symbol descriptions are omitted; output is bounded and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_vmcoreinfo",
            description: "Parse Linux VMCOREINFO key/value data from validated ELF notes.",
            state: ExtractorState::Implemented,
            limitations: "Scans bytes present in the image file and reports file offsets; Volatility scans translated-layer offsets. Missing pages and notes outside the file bytes are not reconstructed, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_elfs",
            description: "Find valid ELF identification headers at Linux process VMA start addresses.",
            state: ExtractorState::Implemented,
            limitations: "This matches Volatility's memory-mapped ELF scan at the VMA start but only validates the 16-byte ELF identification header; program headers and loader link maps are not parsed, mapped files are not dumped, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "regex_scan",
            description: "Search mapped memory regions with a byte regular expression.",
            state: ExtractorState::Implemented,
            limitations: "Uses Rust regex syntax without look-around or backreferences. Matches cannot cross mapped memory-region boundaries, output bytes are context-limited, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_vmaregexscan",
            description: "Scan Linux process virtual-memory areas with a byte regular expression through user page tables.",
            state: ExtractorState::Implemented,
            limitations: "Uses Rust regex syntax without look-around or backreferences. Only complete VMAs up to 64 MiB are scanned; matches do not cross VMA boundaries, output context is bounded, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_library_list",
            description: "Recover loader-reported Linux libraries from ELF dynamic tables and link_map chains.",
            state: ExtractorState::Implemented,
            limitations: "Uses user page tables and the Volatility DT_PLTGOT second-entry method. Missing dynamic tables, inaccessible pages, malformed link maps, architectures beyond x86/x86_64, and image comparison with Volatility remain limitations.",
        },
        ExtractorDescriptor {
            id: "linux_ptrace",
            description: "Recover active Linux ptrace tracer and tracee task relationships and flags.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-profile task_struct parent, ptrace, ptraced, and ptrace_entry fields. It relies on the verified active task list, reports unknown flag bits, and has not yet been image-compared with Volatility.",
        },
        ExtractorDescriptor {
            id: "linux_pidhashtable",
            description: "Enumerate Linux tasks through the initial PID namespace's XArray-backed IDR.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-profile init_pid_ns and XArray IDR layouts plus a verified PID 0 anchor. Legacy pid_hash and radix-tree IDR variants and nested PID namespaces are unsupported; image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_check_afinfo",
            description: "Check initialized Linux network seq_operations handlers against core kernel symbols.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports modern >=4.18 x86_64 seq_operations globals. Older afinfo/file_operations layouts, x86, module symbol resolution, and image comparison are not implemented; unresolved pointers do not by themselves prove hooking.",
        },
        ExtractorDescriptor {
            id: "linux_hidden_modules",
            description: "List validated Linux module structures absent from the active modules list.",
            state: ExtractorState::Implemented,
            limitations: "Uses MAE's module structure scan and active-list comparison; Volatility's module-allocation bounds and cache-line alignment filters are not yet reproduced. Stale or freed structures can appear, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_keyboard_notifiers",
            description: "Walk the Linux keyboard notifier chain and resolve callback addresses.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports x86_64 atomic notifier layouts and exact core-symbol matches. Module callback lookup, x86 support, and image comparison are pending; unresolved callbacks do not by themselves prove hooking.",
        },
        ExtractorDescriptor {
            id: "linux_check_creds",
            description: "Find active Linux tasks that share the same profile-described credential object.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact profile with task_struct.cred and cred layouts. Shared credentials can be normal for threads or deliberately shared processes; only verified active tasks are considered, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_check_idt",
            description: "Read Linux IDT gates and resolve handlers against exact-profile core kernel symbols.",
            state: ExtractorState::Implemented,
            limitations: "Currently x86_64 only. It checks IDT vectors 0-19 and 128, resolves exact core symbol matches, and does not resolve module handlers or function interior addresses; unresolved entries do not prove hooking, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_check_syscall",
            description: "Read Linux syscall handler tables and resolve handlers against exact-profile core symbols.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports x86_64 tables only. It infers table lengths from profile metadata and neighboring symbols, does not resolve syscall names or module handlers, and does not infer hook status from unresolved symbols; image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_malfind",
            description: "Find active Linux process mappings with RWX, anonymous RX, or executable dirty pages.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-profile VMA layouts and supported x86/x86_64 process page tables for dirty-page checks. Reports indicators, not proof of injection; disassembly and region dumping are not implemented, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_dmesg",
            description: "Recover Linux kernel messages from the profile-described printk buffer.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release DWARF or exact-banner ISF symbols and validated kernel address mappings. Legacy character buffers and Linux 3.x struct log records are supported with a 16 MiB bound. Modern printk descriptor/data rings are decoded when profile layouts and runtime mappings validate; the page-table relocation path was validated on Ubuntu 6.5 x86_64. Only finalized records are returned, and unfinalized, overwritten, or otherwise unavailable records cannot be recovered.",
        },
        ExtractorDescriptor {
            id: "linux_iomem",
            description: "Walk the Linux kernel iomem_resource tree to report memory and I/O resource ranges.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact-release profile with the iomem_resource symbol and resource layout, plus a supported x86_64 kernel page-table root and KASLR slide. The walk is bounded and detects repeated pointers; other architectures and layout families are not covered yet.",
        },
        ExtractorDescriptor {
            id: "linux_network_interfaces",
            description: "Recover Linux network interfaces and profile-described IPv4/IPv6 addresses across network namespaces.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-release net_namespace_list, net, net_device, qdisc, and address-structure layouts. The initial reader supports x86_64 page tables; absent IPv4/IPv6 layouts, unreadable addresses, duplicate links, and bounds remain explicit. Volatility row parity has not yet been image-compared.",
        },
        ExtractorDescriptor {
            id: "process_memory_read",
            description: "Read a bounded process virtual-address range through supported Linux or Windows process page tables.",
            state: ExtractorState::Implemented,
            limitations: "Reads at most 4096 bytes and returns hex plus printable ASCII. Linux requires a supported x86 or x86_64 profile and paging mode; Windows supports Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus supported AMD64 layouts derived from a matching kernel PDB. Aligned 32-bit roots are checked as both PAE and non-PAE; conflicting translations remain incomplete. Partial page ranges are reported incomplete rather than returned as complete data.",
        },
        ExtractorDescriptor {
            id: "linux_memory_regions",
            description: "Enumerate Linux process virtual-memory ranges from profile-described VMA lists or x86_64 maple trees.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact-release local DWARF or exact-banner ISF profile with a supported legacy mm_struct.mmap list or x86_64 maple-tree layout. Dentry-plus-mount paths are reconstructed when profile fields and kernel objects are available; otherwise paths may be dentry-only or unavailable. 32-bit maple trees and page residency are not covered.",
        },
        ExtractorDescriptor {
            id: "linux_file_descriptors",
            description: "Enumerate process open-file descriptor tables using profile-described Linux kernel structures.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-release DWARF or exact-banner ISF layouts and readable kernel objects; absent or vmalloc-backed tables remain incomplete. Paths follow dentry and mount chains when metadata is available, but process-relative roots may differ and descriptor snapshots may be stale.",
        },
        ExtractorDescriptor {
            id: "linux_find_file",
            description: "Discover resident Linux filesystem paths and inode addresses from mounted dentry trees and superblock inode lists.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact profile-described mount hash, vfsmount, dentry, super_block, and inode layouts. Dentry-linked files have reconstructed paths; superblock inode-list entries without resident dentries return path=null and cannot be assigned filenames. The bounded mount/inode-list traversal may be incomplete when buckets or links are unreadable, and inodes evicted from both lists and memory are not found. Returned inode addresses can be passed to linux_page_cache.",
        },
        ExtractorDescriptor {
            id: "linux_page_cache",
            description: "Enumerate cached Linux file pages for a selected inode address.",
            state: ExtractorState::Implemented,
            limitations: "Profile-described XArray and legacy radix-tree layouts require exact profile fields and kernel page tables. An inode address can come from a file descriptor, memory region, mounted dentry tree, or superblock inode list; an inode-list row may have no recoverable path. Explicit reconstruction writes a sparse file and manifest with missing ranges; holes are zero-filled and exports are partial when any source pages are unavailable.",
        },
        ExtractorDescriptor {
            id: "windows_command_lines",
            description: "Read Windows process command lines through supported PEB structures and process page tables.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 layouts from a matching kernel PDB; XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. All referenced pages must be present in the image.",
        },
        ExtractorDescriptor {
            id: "windows_envars",
            description: "Read Unicode process environment blocks through supported Windows PEB structures and process page tables.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 layouts from a matching kernel PDB; XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. Environment blocks are capped at 1 MiB and require a double-null terminator. Missing pages or invalid blocks remain incomplete. XP flat VMware reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_userassist",
            description: "Decode per-user Windows UserAssist program history from NTUSER registry hives.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 binary layouts plus validated Windows 10 build 19041 and Windows 11 24H2 build 26100 value layouts. Results are per-user registry history and do not prove a program completed successfully; malformed values remain unavailable, and hive discovery or unreadable cells can leave the scan incomplete.",
        },
        ExtractorDescriptor {
            id: "windows_shimcache",
            description: "Decode Windows AppCompatCache (Shimcache) records from the active SYSTEM registry control set.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 decode registry AppCompatCache; Windows 8.1+ AMD64 images use the separate supported ahcache memory path when a matching PDB resolves its layout (validated on Windows 11 build 26100). Shimcache entries are compatibility-cache evidence and do not prove successful execution; malformed records or unreadable pages remain incomplete.",
        },
        ExtractorDescriptor {
            id: "windows_shellbags",
            description: "Recover Windows Shellbag folder and file navigation records from per-user registry hives.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 plus the validated Windows 11 24H2 build 26100 registry path. Standard NTUSER.DAT and UsrClass.dat Shell/ShellNoRoam roots are scanned; unsupported ShellItem types, unreadable registry cells, and bounded traversal remain incomplete. Folder-navigation records do not prove file execution or successful access.",
        },
        ExtractorDescriptor {
            id: "windows_iehistory",
            description: "Recover resident Internet Explorer URL cache records from process memory.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 only. XP PAE or non-PAE mode is selected by validating the KPCR self pointer. URL cache records can be stale and do not prove a user viewed or downloaded content. DEST, LEAK, and REDR records and full cached response bodies are not included; strings cut off by unmapped pages remain partial, and process walks that fail keep the scan incomplete.",
        },
        ExtractorDescriptor {
            id: "windows_command_history",
            description: "Recover console command history buffers from Windows console processes.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 layouts only. Histories are discovered by scanning conhost.exe or csrss.exe address space for validated structures; command slots may be stale and are returned as observed. XP PAE or non-PAE mode is selected by validating the KPCR self pointer; flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_consoles",
            description: "Recover Windows console titles, linked histories, and screen-buffer text.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 layouts only. XP PAE or non-PAE mode is selected by validating the KPCR self pointer. Console records are signature-scanned in conhost.exe or csrss.exe and validated with linked history and screen structures. Attached process IDs depend on recovered process handle entries and EPROCESS candidates; executable alias lists are not recovered and title strings may be unavailable. Screen pages must be resident. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "modules",
            description: "Enumerate kernel and process modules.",
            state: ExtractorState::Implemented,
            limitations: "Linux kernel module candidates use exact-release local DWARF or supported x64 ISF and a structure scan; x86 profiles and x86_64 profiles with a resolvable init_task relocation can cross-check candidate links against the exact modules global. Windows user-mode loader entries use fixed Windows 7/XP layouts or supported AMD64 offsets from a matching kernel PDB; linked kernel drivers use the separate windows_kernel_modules extractor with fixed Windows 7/XP or PDB-derived AMD64 layouts. Manually mapped or unlinked modules are not covered.",
        },
        ExtractorDescriptor {
            id: "windows_modules",
            description: "Enumerate Windows user-mode modules through process PEB loader lists.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 layouts derived from a matching kernel PDB; XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. User-mode loader lists omit manually mapped or unlinked modules, and kernel drivers are not covered.",
        },
        ExtractorDescriptor {
            id: "windows_kernel_modules",
            description: "Enumerate linked Windows kernel drivers through validated KDBG or PDB-derived list state.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 uses KDBG scanning validated through the System page tables; XP SP3 x86 selects PAE or non-PAE by validating the KPCR self pointer before following KDBG; supported AMD64 builds use matching PDB-derived module-list offsets (validated on Windows 10 build 19041 and Windows 11 build 26100). Reports linked drivers and does not find unlinked or unloaded drivers; XP flat VMware page-frame reads are disclosed as a hypothesis when no snapshot map exists.",
        },
        ExtractorDescriptor {
            id: "windows_driver_objects",
            description: "Scan protected Windows driver pool allocations for validated Driver objects.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus the validated Windows 11 24H2 build 26100 PDB path. XP selects PAE or non-PAE only after validating the KPCR self pointer. Pool candidates can be stale or freed and do not prove current loaded-driver membership; compare their DriverStart fields with the linked kernel-module list. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_handles",
            description: "Enumerate process handles and object types using fixed Windows 7/XP layouts or supported AMD64 PDB layouts.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 handle/object layouts from matching kernel PDBs (validated on raw Windows 10 build 17134, Windows 10 build 19041, and Windows 11 build 26100). Raw images resolve ObHeaderCookie and ObTypeIndexTable through the uniquely validated PDB-matched kernel base; crash dumps use the KDBG kernel base. XP selects PAE or non-PAE only after validating the KPCR self pointer; flat VMware page-frame reads may rely on an explicitly disclosed hypothesis. Windows transition pages are read when captured. Object-header names, FILE_OBJECT paths, and registry-key paths are reported when their backing structures are readable; malformed or unmapped name records remain unavailable. Unreadable tables, bounded inline arrays, and unresolved objects remain partial.",
        },
        ExtractorDescriptor {
            id: "windows_files",
            description: "Scan protected Windows kernel pools for FILE_OBJECT candidates and names.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-derived AMD64 paths validated on Windows 10 builds 17134 and 19041 and Windows 11 24H2 build 26100. XP selects PAE or non-PAE only after validating the KPCR self pointer. Pool objects can be stale or freed and do not prove a file is currently open; device and file names may be unavailable when their kernel pages are absent. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_threads",
            description: "Scan ETHREAD candidates and enumerate active process thread lists where supported.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-derived active-thread lists on supported AMD64 builds (validated on Windows 10 builds 17134, 19041, and Windows 11 build 26100). PDB results preserve StartAddress and Win32StartAddress separately and retain forward-reachable entries with malformed reciprocal links or CIDs that disagree with the containing process list; these anomalies mark the list incomplete and expose the list PID and raw CID agreement flag. Pool candidates can be stale or freed and are not always validated against owning process thread lists; thread start and exit times can be zero or unavailable. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_mutants",
            description: "Scan protected Windows kernel pools for named KMUTANT objects.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-derived paths validated on Windows 10 build 19041 and Windows 11 24H2 build 26100. XP PAE or non-PAE mode is selected by validating the KPCR self pointer. Pool objects can be stale or freed and do not prove that a mutex remains active; owner-thread/CID fields are optional when the thread pages are unavailable. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_registry_hives",
            description: "Scan Windows kernel pools for validated registry hive candidates and names.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed scans plus supported Windows 8.1+ AMD64 PDB-derived pool-table and hive-list paths (validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100). XP selects PAE or non-PAE only after validating the KPCR self pointer and uses that mode for hive names, reverse mappings, and active-list reads. CMHIVE pool candidates may be stale or freed; active hive-list membership requires a fully mapped reciprocal list. Names and kernel virtual aliases are optional when pages are unavailable. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_registry",
            description: "Walk Windows registry hive cells to recover a requested key, subkeys, and values.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus supported AMD64 registry layouts derived from a matching kernel PDB (validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100); XP selects PAE or non-PAE only after validating the KPCR self pointer. Requires readable HHIVE maps and registry cells. Recursive traversal is capped at 32 levels and reports when deeper child keys remain; result count is separately bounded. Windows version 5 big-data chains up to 64 KiB are reconstructed with count and length checks. Larger values, malformed chains, and absent cell pages remain incomplete; recovered/deleted cells do not prove current registry state. XP flat VMware offsets without snapshot metadata are a disclosed hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_auditpol",
            description: "Decode configured Windows audit categories from SECURITY\\Policy\\PolAdtEv.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 only. Reads the REG_NONE policy blob from a discovered SECURITY hive; an incomplete overall registry scan is reported separately from target-key decoding. Configured audit settings do not prove that events were generated or retained. XP flat VMware offsets without snapshot metadata are a disclosed hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_privileges",
            description: "Recover process token privilege presence and enabled state from matching PDB layouts.",
            state: ExtractorState::Implemented,
            limitations: "Verified AMD64 kernel PDBs only; requires readable PDB-derived EPROCESS and token mappings. Emits named privilege LUIDs 2 through 36 and preserves per-process read failures and active-list membership. Primary-token state does not prove per-thread effective privileges or that a privilege was exercised.",
        },
        ExtractorDescriptor {
            id: "windows_sids",
            description: "Recover process primary-token user and group SIDs with raw group attributes.",
            state: ExtractorState::Implemented,
            limitations: "Requires a matching AMD64 kernel PDB and readable process token mappings; validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100. When an EPROCESS virtual address is unavailable, the token fast reference can be read from the validated process candidate's file offset. Well-known SID names and common domain RID names are included; ProfileList user names are resolved when SOFTWARE hive cells are readable; custom service and group names may remain unknown. Primary-token groups do not establish thread impersonation identity, and processes outside a complete active-process list may be stale.",
        },
        ExtractorDescriptor {
            id: "windows_shutdown_time",
            description: "Read the active SYSTEM control set's Windows shutdown timestamp.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 plus the validated Windows 11 24H2 build 26100 PDB registry path. Reads the active ControlSet's Control\\Windows\\ShutdownTime FILETIME; if SYSTEM\\Select\\Current is missing, ControlSet001 is disclosed as a fallback. The value does not establish a clean shutdown or the memory acquisition time. XP flat VMware offsets without snapshot metadata are a disclosed hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_atoms",
            description: "Scan Windows kernel pool allocations for string atom table entries.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86. XP PAE or non-PAE mode is selected by validating the KPCR self pointer. Session and window-station associations are not recovered; XP process-to-session attribution is unavailable. Pool candidates may be stale or freed, and unmapped atom chains remain incomplete.",
        },
        ExtractorDescriptor {
            id: "windows_services",
            description: "Recover Windows service records from the Service Control Manager process.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 plus PDB-derived paths validated on Windows 10 build 19041 and Windows 11 24H2 build 26100. XP selects PAE or non-PAE only after validating the KPCR self pointer. Scanning depends on services.exe and resident service-record pages. Registry service configuration is reported separately after resolving SYSTEM\\Select\\Current; unreadable hives or missing cells leave its separate status incomplete, and ServiceDll is optional under Parameters. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_memory_regions",
            description: "Enumerate virtual memory regions from Windows process VAD trees.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 VAD layouts from a matching kernel PDB; XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. Mapped FILE_OBJECT.FileName values are optional when the backing-object chain is available, working-set residency is not included, and VAD ranges do not prove captured page contents.",
        },
        ExtractorDescriptor {
            id: "windows_malfind",
            description: "Scan executable-and-writable Windows process VADs for injection candidates and sample their memory.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus supported AMD64 VAD layouts from a matching kernel PDB; XP selects PAE or non-PAE only after validating the KPCR self pointer. This Volatility-style protection heuristic identifies candidates, not malicious injection. Samples are bounded to 64 bytes; absent pages and very large empty regions remain incomplete, and XP flat VMware offsets without snapshot metadata are a disclosed hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_network",
            description: "Recover Windows TCP and UDP endpoint candidates from kernel pool allocations.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 TcpE/TcpL/UdpA and XP SP3 x86 TCPT/TCPA fixed layouts are supported; XP active-table reads select PAE/non-PAE through unique KPCR self-pointer validation. Windows 11 24H2 build 26100 uses a separately validated PDB-informed pool path. Endpoint pool records can be stale; SYN/TIME_WAIT object types are not covered. XP SP3 x86 rows can be cross-checked against tcpip.sys tables when those resolve.",
        },
        ExtractorDescriptor {
            id: "network",
            description: "Recover sockets, connections, and network artifacts.",
            state: ExtractorState::Implemented,
            limitations: "Profile-driven Linux IPv4/IPv6 TCP and UDP inet_sock scans plus profile-driven AF_UNIX unix_sock scans. TCP/UDP and AF_UNIX owners are linked only when a recovered process descriptor's socket.sk pointer exactly matches; unmatched ownership is not proof of no owner. AF_UNIX active membership is checked when an exact table symbol and reciprocal hlist layout resolve. Packet carving is not implemented.",
        },
        ExtractorDescriptor {
            id: "linux_unix_sockets",
            description: "Recover profile-described Linux AF_UNIX socket candidates, pathnames, peer pathnames, and process descriptor owners when pointers match.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-release DWARF or exact-banner ISF layouts for unix_sock and unix_address and a direct-map inference from recovered Linux tasks to read pathnames. Process owners are attributed only when a recovered file descriptor's socket.sk pointer matches. Active Unix socket-table membership is checked only when the exact table symbol, inferred bucket extent, and reciprocal hlist links validate; absent symbols/pages, stale objects, and unsupported layouts remain incomplete.",
        },
        ExtractorDescriptor {
            id: "files",
            description: "Find embedded ELF, PE, PDF, ZIP/GZIP members, and SQLite database candidates in mapped memory.",
            state: ExtractorState::Implemented,
            limitations: "Bounded mapped-memory scan for structurally plausible ELF, PE, PDF, ZIP/GZIP members, and SQLite candidates. GZIP CRC32 and size are validated; members are bounded to 64 MiB and exported one at a time. SQLite validation covers its 100-byte header and declared page extent, not every B-tree page; export requires the declared database span to be mapped contiguously. Fragmented-file reconstruction and full ZIP archive reconstruction are not implemented. PE export rebuilds a section-based file layout from loaded memory and may retain runtime relocations or omit unavailable sections.",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::registry;

    #[test]
    fn codex_catalog_advertises_verified_amd64_pdb_paths() {
        let extractors = registry();
        for id in [
            "processes",
            "process_memory_read",
            "windows_command_lines",
            "windows_envars",
            "modules",
            "windows_modules",
            "windows_kernel_modules",
            "windows_driver_objects",
            "windows_handles",
            "windows_files",
            "windows_threads",
            "windows_mutants",
            "windows_registry_hives",
            "windows_registry",
            "windows_services",
            "windows_memory_regions",
            "windows_malfind",
            "windows_network",
        ] {
            let descriptor = extractors
                .iter()
                .find(|descriptor| descriptor.id == id)
                .unwrap_or_else(|| panic!("missing extractor descriptor {id}"));
            assert!(
                descriptor.limitations.contains("PDB"),
                "{id} does not advertise its tested AMD64 PDB path: {}",
                descriptor.limitations
            );
        }
        let files = extractors
            .iter()
            .find(|descriptor| descriptor.id == "windows_files")
            .expect("missing Windows files descriptor");
        assert!(
            files
                .limitations
                .contains("Windows 10 builds 17134 and 19041")
        );
        assert!(files.limitations.contains("Windows 11 24H2 build 26100"));
        for id in [
            "windows_userassist",
            "windows_shellbags",
            "windows_shutdown_time",
        ] {
            let descriptor = extractors
                .iter()
                .find(|descriptor| descriptor.id == id)
                .unwrap_or_else(|| panic!("missing extractor descriptor {id}"));
            assert!(
                descriptor.limitations.contains("Windows 11"),
                "{id} does not advertise its validated Windows 11 path: {}",
                descriptor.limitations
            );
        }
    }

    #[test]
    fn codex_catalog_describes_the_validated_modern_linux_dmesg_path() {
        let descriptor = registry()
            .into_iter()
            .find(|descriptor| descriptor.id == "linux_dmesg")
            .expect("missing Linux dmesg extractor descriptor");
        assert!(descriptor.limitations.contains("Ubuntu 6.5 x86_64"));
        assert!(descriptor.limitations.contains("Only finalized records"));
        assert!(
            !descriptor
                .limitations
                .contains("reported unsupported until their runtime mapping is validated")
        );
    }

    #[test]
    fn codex_catalog_lists_the_validated_windows_builds() {
        let extractors = registry();
        for (id, expected_builds) in [
            (
                "windows_registry_hives",
                [
                    "Windows 10 builds 17134 and 19041",
                    "Windows 11 build 26100",
                ],
            ),
            (
                "windows_services",
                ["Windows 10 build 19041", "Windows 11 24H2 build 26100"],
            ),
            (
                "windows_registry",
                [
                    "Windows 10 builds 17134 and 19041",
                    "Windows 11 build 26100",
                ],
            ),
        ] {
            let descriptor = extractors
                .iter()
                .find(|descriptor| descriptor.id == id)
                .unwrap_or_else(|| panic!("missing Windows extractor descriptor {id}"));
            for expected in expected_builds {
                assert!(
                    descriptor.limitations.contains(expected),
                    "{id} does not advertise {expected}: {}",
                    descriptor.limitations
                );
            }
        }
    }
}
