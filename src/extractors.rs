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
            id: "framework_info",
            description: "Report MAE's package version, build target, and registered extractor inventory.",
            state: ExtractorState::Implemented,
            limitations: "Lists MAE components rather than Volatility framework interfaces; this is diagnostic metadata and does not analyze a memory image.",
        },
        ExtractorDescriptor {
            id: "isf_info",
            description: "Inspect a Volatility 3 ISF profile's metadata and inventory its symbols and type definitions.",
            state: ExtractorState::Implemented,
            limitations: "Reads JSON and XZ-compressed JSON ISFs up to 512 MiB uncompressed. Validates required top-level sections and reports counts, but does not verify profile compatibility with a memory image or validate nested layouts and addresses.",
        },
        ExtractorDescriptor {
            id: "machoinfo",
            description: "Read Mach-O memory-dump headers and report memory segment mappings.",
            state: ExtractorState::Implemented,
            limitations: "Parses little-endian 32-bit and 64-bit Mach-O headers and LC_SEGMENT/LC_SEGMENT_64 commands. Big-endian/fat binaries, virtual-layer construction, and Volatility 2 image comparison are not included.",
        },
        ExtractorDescriptor {
            id: "image_inspect",
            description: "Identify memory-image containers and map their available physical-memory ranges.",
            state: ExtractorState::Implemented,
            limitations: "Maps little-endian LiME, ELF core, Windows full dumps, x86/x64 Windows bitmap dumps, and VMware .vmem images with sibling .vmsn/.vmss metadata. Recognizes supported little-endian Mach-O dumps but does not map their virtual segments as physical addresses. A .vmem without metadata remains byte-scannable without physical addresses; unknown formats are treated as raw bytes. Other container types are unsupported.",
        },
        ExtractorDescriptor {
            id: "layerwriter",
            description: "List and export MAE's primary raw or mapped physical memory layer.",
            state: ExtractorState::Implemented,
            limitations: "Exports mapped physical ranges into a flat address-space file with zero-filled gaps, or copies raw bytes when no physical map is available. Does not export symbol-mapped virtual layers; output is capped at 1 TiB. Volatility image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "patcher",
            description: "Find pages matching Volatility pagescan XML rules and preview the configured byte replacements.",
            state: ExtractorState::Implemented,
            limitations: "Read-only preview of first matches on mapped 4 KiB pages. XML is bounded to 16 MiB and 4096 rules; scans default to 20 million pages and cap at 100 million. Each constraint and replacement must fit within one page. Applying patches, writing a patched image, and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "vmscan",
            description: "Scan mapped physical pages for known Intel VMCS structures and validate VMCS control fields.",
            state: ExtractorState::Implemented,
            limitations: "Recognizes the five architecture signatures bundled with Volatility 3 Framework 2.28.2 and scans page starts in mapped physical ranges. A structurally valid VMCS does not prove that it was active at capture time; image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_lime_info",
            description: "Report validated physical-memory ranges from LiME segment headers.",
            state: ExtractorState::Implemented,
            limitations: "Supports little-endian LiME images recognized and validated by the image reader; image comparison with Volatility 2 LiMEInfo is pending.",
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
            id: "banners",
            description: "Recover likely Linux, Darwin, and Windows kernel banner identities from memory images.",
            state: ExtractorState::Implemented,
            limitations: "Finds Linux and Darwin kernel version strings plus known Windows kernel CodeView PDB records. These heuristics do not identify every OS build; version strings can be overwritten, and Windows CodeView identity is not the same as a product/version string. Image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_banner",
            description: "Recover Linux kernel version banner strings without symbols.",
            state: ExtractorState::Implemented,
            limitations: "Searches for the exact ASCII Linux banner prefix; no virtual-address translation.",
        },
        ExtractorDescriptor {
            id: "linux_strings",
            description: "Extract image strings and attribute captured physical pages to Linux process virtual mappings.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-profile task, VMA, and page-table walks. Only captured user process mappings are attributed; kernel and module mappings, uncaptured pages, and Volatility image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "linux_aslr_shift",
            description: "Report x86 or x86_64 Linux virtual and physical kernel relocation shifts validated through init_task.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact profile, validated PID 0 task, and captured kernel page tables. x86 uses the conventional 0xc0000000 kernel virtual base; x86_64 uses 0xffffffff80000000. Image comparison is pending. Reported shifts describe relocation but do not identify its cause.",
        },
        ExtractorDescriptor {
            id: "linux_arp",
            description: "Recover Linux IPv4 and IPv6 neighbor-cache entries with their device and link-layer address.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports x86 and x86_64 exact profiles with linked neigh_table lists or the legacy four-pointer array and supported neighbor hash layouts. Traversal is bounded; only readable AF_INET/AF_INET6 neighbors with a readable device are returned. Image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "windows_psxview",
            description: "Compare Windows EPROCESS candidates with ActiveProcessLinks, PspCidTable, CSRSS process handles, and pool-scanned ETHREAD owner PIDs.",
            state: ExtractorState::Implemented,
            limitations: "Exposes the physical EPROCESS candidate scan, validated active process list, candidate membership in PspCidTable, CSRSS process handles, and pool-scanned ETHREAD owner PIDs on fixed Windows 7/XP layouts. Each row assessment summarizes all five memberships and preserves unavailable views as unknown. CSRSS negative membership requires all recovered CSRSS handle tables to close; the thread-owner view is PID-based and pool records may be stale. PspCidTable and CSRSS do not independently recover objects. The candidate scan is not Volatility's pool-tag PsScan; session and desktop views remain pending. Divergence can reflect smear or termination as well as hiding; image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_vad_dump",
            description: "Export a selected process VAD from translated memory pages.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64, XP SP3 x86, and supported AMD64 PDB layouts; one VAD up to 1 GiB per invocation. Missing pages are zero-filled and reported. Image comparison with Volatility VADDump is pending.",
        },
        ExtractorDescriptor {
            id: "windows_dumpfiles",
            description: "Export committed file-backed Windows VAD pages and resident PDB-described DataSectionObject/ImageSectionObject cache pages.",
            state: ExtractorState::Implemented,
            limitations: "Exports mapped VAD pages and resident ControlArea/Subsection pages for DataSectionObject and ImageSectionObject on verified PDB-derived AMD64 layouts. SharedCacheMap/VACB, fixed/x86 layouts, and unmapped content remain pending.",
        },
        ExtractorDescriptor {
            id: "processes",
            description: "Find Windows EPROCESS and Linux task_struct candidates, recover profile-described Linux user/group IDs and capability sets, and cross-check active-list membership when supported structures resolve.",
            state: ExtractorState::Implemented,
            limitations: "Windows uses fixed Windows 7 SP1 x64 and XP SP3 x86 layouts or AMD64 layouts derived from a matching verified kernel PDB; PDB active-list membership requires a validated kernel base, System page tables, and PsActiveProcessHead evidence, using KDBG when present or the in-memory PE CodeView identity for supported raw images. Linux uses exact-release DWARF or exact-banner ISF profiles. Linux credential IDs are raw kernel IDs without user-namespace translation; capability sets are decoded only when exact profile field widths are available. Candidate scans may include stale records, and hidden-process coverage is not complete.",
        },
        ExtractorDescriptor {
            id: "windows_pslist",
            description: "List Windows processes verified in ActiveProcessLinks with Volatility-style offsets, IDs, image names, process times, and PDB-described thread/WoW64 fields.",
            state: ExtractorState::Implemented,
            limitations: "Uses supported fixed Windows 7/XP layouts or matching AMD64 kernel PDB offsets. Thread count, WoW64 state, and exit time are decoded from verified fixed layouts or profile fields. Session IDs use fixed Windows 7 or profile-described session structures; cached handle counts use fixed Windows 7/XP or PDB-described _HANDLE_TABLE.HandleCount fields. x86 PDB layouts, broader build coverage, and image comparison remain pending. Incomplete walks preserve diagnostics and unknown candidates are omitted.",
        },
        ExtractorDescriptor {
            id: "windows_psscan",
            description: "Find Windows processes through EPROCESS pool tags and structural validation.",
            state: ExtractorState::Implemented,
            limitations: "Intersects Pro\\xe3/Proc pool-tag headers with MAE's structurally validated EPROCESS candidates and reports thread count, cached handle count, session ID, WoW64 state, active-list membership, and process times when readable. Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed pool headers and AMD64 PDB-described pool headers with all required fields are supported. File output is marked Disabled because process dumping is not implemented; modern layouts without a matching PDB and image comparison remain pending. Pool candidates can be stale or freed.",
        },
        ExtractorDescriptor {
            id: "linux_threads",
            description: "Report verified Linux process leaders and their profile-enumerated user threads.",
            state: ExtractorState::Implemented,
            limitations: "Uses the validated init_task.tasks process list and profile-described thread_group/signal.thread_head walks. Returns process identity, thread IDs/names/classification/offsets, leader UID/GID/EUID, and thread_info.addr_limit from the legacy +8 thread-info offset on kernels before 5.10 when physical offsets are available. Kernel-thread-group traversal, newer layouts, and image comparison with Volatility 2 linux_threads remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_pslist",
            description: "List verified active Linux tasks using Volatility-style PID, TID, PPID, comm, credential, DTB, creation-time, and offset fields.",
            state: ExtractorState::Implemented,
            limitations: "Uses entries individually verified in the profile-described init_task.tasks list and preserves active-list status. PID filtering, user-thread traversal through profile-described thread_group or signal.thread_head lists, comm decoration, and nanosecond-based creation times with recovered root boot time are supported when required fields are present. Physical DTB values are read from mm_struct.pgd through the inferred direct map; kernel threads or unreadable roots remain null with diagnostics. Optional executable reconstruction needs an existing output directory and reports zero-filled missing ranges; unavailable fields and incomplete walks remain explicit.",
        },
        ExtractorDescriptor {
            id: "linux_pslist_cache",
            description: "Enumerate Linux task_struct objects from the legacy SLAB cache, optionally including unallocated objects.",
            state: ExtractorState::Implemented,
            limitations: "Uses profile-described task_struct objects from legacy SLAB full, partial, and optionally free slab lists. SLUB is unsupported; cache object validation, allocator variants, and image comparison remain partial.",
        },
        ExtractorDescriptor {
            id: "linux_psscan",
            description: "Scan Linux physical memory for profile-resolved sched_class pointers and validate matching task_struct candidates.",
            state: ExtractorState::Implemented,
            limitations: "Uses Volatility-style profile scheduler-pointer signatures when exact symbols and sched_class offsets resolve; otherwise returns the aligned task scan as an explicit fallback. Filters to Volatility's PID and exit_state ranges, reports active-list evidence, and retains uncertain membership. Candidate validation, profile coverage, and image-backed comparison remain partial.",
        },
        ExtractorDescriptor {
            id: "linux_capabilities",
            description: "Report profile-described capability sets for recovered Linux tasks.",
            state: ExtractorState::Implemented,
            limitations: "Reuses exact-release Linux task and credential recovery; reports TID, TGID, PPID, EUID, and inheritable/permitted/effective/bounding/ambient sets. Credentials remain in raw kernel ID space, unsupported capability fields remain unavailable, Intel x86/x86_64 only, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_pstree",
            description: "Render active Windows processes as a parent/child tree with Volatility-style process metadata.",
            state: ExtractorState::Implemented,
            limitations: "Uses the supported Windows PsList active-process walk and returns thread count, cached handle count, session ID, WoW64 state, process times, EPROCESS audit image path, PEB command line, and PEB image path when readable. An optional identity-matched AMD64 PDB extends build coverage; physical offsets and PID filtering with selected-process ancestors and descendants are supported. Image comparison remains pending. Duplicate PIDs, missing parents, truncation, and incomplete active-list walks remain visible.",
        },
        ExtractorDescriptor {
            id: "linux_pstree",
            description: "Render recovered Linux process leaders or optional user-thread rows as a parent/child tree with PID filtering.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release process candidates and recovered real-parent PIDs. User threads can be included, task IDs can be filtered, and comm decoration uses task_struct.flags when available in the profile. If flags are unavailable, thread inclusion is incomplete and decoration is omitted. Missing parents, duplicate IDs, cycles, candidate truncation, and uncertain active-task membership remain visible in diagnostics.",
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
            id: "linux_maps",
            description: "List Linux VMAs in a Volatility 3 proc.Maps-style row view.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release DWARF or exact-banner ISF and supported VMA lists, red-black trees, or x86_64 maple trees. PID/address filters are supported; optional dump behavior is separate, metadata fields can remain null when inode/superblock pages are unavailable, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_psaux",
            description: "Render active Linux process argument ranges as PID, PPID, COMM, and ARGS rows.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release DWARF or exact-banner ISF task and mm_struct layouts plus supported x86/x86_64 user page tables. Only active process leaders are listed; arguments are capped at 1 MiB, missing pages and PPIDs remain incomplete, kernel threads render as [comm], and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_dynamic_env",
            description: "Recover NAME=VALUE environment entries for Linux process leaders.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release DWARF or exact-banner ISF mm_struct.env_start/env_end ranges and x86/x86_64 user page tables. It does not reproduce Volatility 2's Bash-specific task.bash_environment() helper; environment buffers are capped at 1 MiB and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_envars",
            description: "Render Linux process environment variables as PID, PPID, COMM, KEY, VALUE rows.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-profile DWARF or exact-banner ISF mm_struct environment ranges and supported x86/x86_64 process page tables. Applies Volatility 3 Envars' 8192-byte environment limit, skips kernel threads, stops at malformed entries, and leaves missing pages incomplete; image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_bash_env",
            description: "Recover Linux process environment entries through the Volatility 2 Bash-env plugin view.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release DWARF or exact-banner ISF mm_struct.env_start/env_end ranges rather than Volatility 2's Bash-specific task.bash_environment() helper. Environment buffers are capped at 1 MiB and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_psenv",
            description: "Render per-process Linux environment strings through the Volatility 2 PsEnv view.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-profile DWARF or exact-banner ISF mm_struct environment ranges and supported x86/x86_64 user page tables. Follows linux_psenv's sub-4096-byte range guard and omits entries whose values contain another '='; kernel threads return empty environment strings and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "macos_processes",
            description: "Walk the macOS kernel allproc list using a matching ISF and captured x86_64 page tables.",
            state: ExtractorState::Implemented,
            limitations: "Validated for Mavericks 10.9.3 x64. MAE matches installed ISFs by their exact embedded Darwin banner and can download the official Volatility Foundation macOS symbol pack, pinned by SHA-256, when no local match exists. Other macOS releases, loaded modules, and additional kernel artifacts are not yet corpus-validated. A malformed or unreadable list remains incomplete.",
        },
        ExtractorDescriptor {
            id: "macos_version",
            description: "Recover Darwin kernel version banner strings with image offsets.",
            state: ExtractorState::Implemented,
            limitations: "Scans mapped image bytes without symbols. A recovered banner is embedded evidence and does not prove it is the active kernel version; repeated cached or stale copies are retained. The extractor provides Volatility 2 mac_version-style version strings, not machine CPU or RAM inventory.",
        },
        ExtractorDescriptor {
            id: "macos_profile",
            description: "Identify the exact macOS ISF matching the embedded Darwin banner and report the validated kernel slide.",
            state: ExtractorState::Implemented,
            limitations: "Identifies only locally available exact-banner ISFs and validates the derived slide using kernel version fields and BootPML4. It does not search Volatility 2's full historical profile catalog or use Catfish-based guesses; broader releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_get_profile",
            description: "Volatility 2 compatibility name for exact-banner macOS profile identification.",
            state: ExtractorState::Implemented,
            limitations: "Uses the macos_profile path and identifies only locally available exact-banner ISFs; historical profile catalog and Catfish-based guesses are not implemented.",
        },
        ExtractorDescriptor {
            id: "macos_find_aslr_shift",
            description: "Volatility 2 compatibility name for the validated exact-profile macOS KASLR slide.",
            state: ExtractorState::Implemented,
            limitations: "Uses the macos_profile path and reports a slide only when an exact-banner ISF and kernel version fields validate; broader release coverage is pending.",
        },
        ExtractorDescriptor {
            id: "macos_machine_info",
            description: "Read the profile-described XNU machine_info record for kernel version, RAM, and CPU counts.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact-banner macOS ISF and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; broader releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_boot_args",
            description: "Read the XNU boot command line through the profile-described PE_state and boot_args structures.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact-banner macOS ISF and captured x86_64 kernel page tables. Reads only the profile-described _PE_state.bootArgs pointer and boot_args.CommandLine array. The initial validated profile path covers Mavericks 10.9.3 x64; broader releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_calendar",
            description: "Carve accepted local Calendar event records from captured macOS image bytes.",
            state: ExtractorState::Implemented,
            limitations: "Scans captured image bytes for the local_ Calendar record format and accepted status marker. Calendar process-private shared/global events, stale-record validation, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_contacts",
            description: "Recover Contacts.app person records from mapped process SQLite regions.",
            state: ExtractorState::Implemented,
            limitations: "Scans writable private process mappings for SQLite 3 headers and bounded :ABPerson records using exact-banner x86_64 ISFs and validated user page tables. Backing paths are not exposed by the current VM-map reader, so private copy-on-write mappings cannot be fully excluded; SQLite page parsing and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_compressed_swap",
            description: "Recover resident raw and WKdm-compressed pages from XNU memory compressor segments.",
            state: ExtractorState::Implemented,
            limitations: "Walks c_segments and c_slot arrays using the Mavericks 10.9.3 x64 kernel ISF, writes resident 4 KiB pages without overwriting and reports SHA-256 hashes and compressor statistics. On-disk segments and codecs other than WKdm are skipped; broader releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_notes",
            description: "Export HTML note records from macOS Notes process memory.",
            state: ExtractorState::Implemented,
            limitations: "Scans writable private mappings of Notes-named processes for bounded <html>...</html> records using exact-banner x86_64 ISFs and validated user page tables. Requires an output directory and creates files without overwriting. Backing paths are not exposed, so private copy-on-write mappings cannot be excluded; other layouts and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_adium",
            description: "Recover Adium message fragments from process memory.",
            state: ExtractorState::Implemented,
            limitations: "Scans writable private mappings of Adium-named processes for bounded timestamp, sender, and message spans using exact-banner x86_64 ISFs and validated user page tables. Supports narrow and interleaved-NUL wide searches, create-only output files, and explicit byte/result bounds. Backing paths cannot be excluded; conversation reconstruction and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_keychain",
            description: "Recover candidate 24-byte key buffers referenced by securityd memory records.",
            state: ExtractorState::Implemented,
            limitations: "Scans the legacy 1 MiB securityd mapping shape for 0x18 signature records and requires each pointer and 24-byte buffer to be readable in the same map. Supports exact-banner x86_64 ISFs and captured user page tables. Candidate keychain-file validation, other architectures/layouts, and image comparison remain pending; candidate bytes may be false positives.",
        },
        ExtractorDescriptor {
            id: "macos_lsmod",
            description: "Walk the profile-described macOS kmod_info list and report kernel modules.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending. Linked records only are reported; unlinked or partially unloaded kernel extensions are not detected.",
        },
        ExtractorDescriptor {
            id: "macos_lsmod_iokit",
            description: "Walk XNU's loaded-kext OSArray and report OSKext paths and kmod links.",
            state: ExtractorState::Implemented,
            limitations: "Uses Mavericks 10.9.3 x64 class offsets from the Volatility profile because these class definitions are absent from the local ISF. OSKext versions are raw packed values; other releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_notifiers",
            description: "Inspect registered IOKit notification callbacks and classify their handler addresses.",
            state: ExtractorState::Implemented,
            limitations: "Walks the gNotifications dictionary using class offsets from the Volatility 2 Mavericks 10.9.3 x64 profile; reports notification keys, service matches, callback addresses, and symbol/kext attribution. Other releases and image comparison remain pending; unknown callbacks alone do not prove hooks.",
        },
        ExtractorDescriptor {
            id: "macos_gkextmap",
            description: "Walk XNU's dedicated kext VM map and correlate mapped ranges with linked kernel modules.",
            state: ExtractorState::Implemented,
            limitations: "Walks the ISF-described g_kext_map and validates 64-bit Mach-O headers at mapped range starts. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending. Entries whose headers are not at range starts are retained but not independently symbol-resolved.",
        },
        ExtractorDescriptor {
            id: "macos_ip_filters",
            description: "Enumerate IPv4 and IPv6 IP filter callbacks and attribute them to exact kernel symbols or loaded kext ranges.",
            state: ExtractorState::Implemented,
            limitations: "Walks exact-profile ipfilter queues and reports non-null input, output, and detach callbacks. The initial profile path covers Mavericks 10.9.3 x64; other layouts and image comparison remain pending. UNKNOWN callbacks are unresolved, not proof of malicious hooks.",
        },
        ExtractorDescriptor {
            id: "macos_interest_handlers",
            description: "Walk IORegistry and enumerate registered IOKit interest callbacks.",
            state: ExtractorState::Implemented,
            limitations: "Walks gRegistryRoot, registry/property dictionaries, IOServiceChildLinks, and bounded interest notifier queues using the Volatility 2 Mavericks 10.9.3 x64 class layouts. Exact kernel symbol and linked-kext attribution is included; other releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_kernel_classes",
            description: "Enumerate loaded macOS C++ classes and attribute metaclass vtable entries.",
            state: ExtractorState::Implemented,
            limitations: "Walks sAllClassesDict and OSMetaClass vtables using Volatility 2 Mavericks 10.9.3 x64 class offsets. Tables are bounded to 1,024 entries; other macOS releases, exact function-level attribution, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_moddump",
            description: "Export loaded macOS kext address ranges selected from the kmod_info list.",
            state: ExtractorState::Implemented,
            limitations: "Exports linked modules by kmod_info.address and size, zero-filling unreadable pages and reporting ranges/hash. The output is a contiguous memory dump, not a reconstructed Mach-O; unlinked kexts, broader releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_memdump",
            description: "Export readable user virtual-memory pages for selected macOS processes.",
            state: ExtractorState::Implemented,
            limitations: "Concatenates readable x86_64 vm_map pages and includes segment-to-virtual-address mappings; unreadable pages are omitted. Per-process byte and process-count bounds apply. This is not a reconstructed executable; other architectures and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_procdump",
            description: "Export each selected macOS process's main dyld-reported Mach-O image from memory.",
            state: ExtractorState::Implemented,
            limitations: "Selects the first dyld image-info entry as the main executable fallback; exports concatenated mapped segment bytes rather than disk layout, capped at 512 MiB per process. Unreadable ranges are zero-filled and reported. Supports 64-bit Mach-O and x86_64 process page tables; exact-banner macOS symbols are required and image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "macos_devfs",
            description: "Inspect active macOS devfs device vnodes and cdevsw handler pointers.",
            state: ExtractorState::Implemented,
            limitations: "Examines only character/block device vnodes found through active mount lists, joins major numbers to profile-described cdevsw entries, and attributes exact kernel symbols or loaded kmods when available. Callback presence is not proof of hooking. Exact-banner Mavericks 10.9.3 x64 profile currently; image comparison pending.",
        },
        ExtractorDescriptor {
            id: "macos_librarydump",
            description: "Export dyld-reported Mach-O images from selected macOS processes.",
            state: ExtractorState::Implemented,
            limitations: "Dumps active dyld-reported images or a caller-supplied base, using concatenated mapped segment memory rather than disk layout; per-image output is capped at 512 MiB. Unreadable pages are zero-filled and reported. Hidden/manual mappings, other architectures, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_mounts",
            description: "Walk the profile-described macOS mountlist TAILQ and report active mounts.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-banner ISF-described mountlist TAILQ and vfsstatfs name fields. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending. Only records reachable from the active list are reported.",
        },
        ExtractorDescriptor {
            id: "macos_sysctl",
            description: "Walk the profile-described macOS sysctl OID tree and report handlers and values.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-banner ISF-described OID lists, basic values, and permission bits. The initial profile path covers Mavericks 10.9.3 x64; handler module/symbol attribution, other releases, and image comparison remain pending. Dynamic handlers are not invoked and unsupported control types are not decoded.",
        },
        ExtractorDescriptor {
            id: "macos_kauth",
            description: "Walk macOS kauth scopes and their fixed-size listener arrays.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-banner ISF-described kauth_scopes TAILQ and embedded kauth_local_listener arrays. The initial profile path covers Mavericks 10.9.3 x64; callback module/symbol attribution, other releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_kevents",
            description: "Walk macOS process kqueue lists and report recognized event filters.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-banner ISF-described fd_knlist, fd_knhash, and p_klist structures. Decodes the pinned plugin's recognized event types and selected vnode/proc/timer flags. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_threads",
            description: "Enumerate threads linked from active macOS process tasks.",
            state: ExtractorState::Implemented,
            limitations: "Walks exact-banner ISF-described task.threads queues and thread.links using the initial Mavericks 10.9.3 x64 profile. Reports thread IDs, states, priorities, continuation addresses, and kernel stacks; start time, user stack mappings, register state, continuation symbol/module attribution, other releases, orphan threads, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_orphan_threads",
            description: "Classify active macOS thread continuation addresses against known mappings.",
            state: ExtractorState::Implemented,
            limitations: "Checks continuations against validated kernel core text, loaded-kext ranges, and the owning process vm_map. The initial profile path covers Mavericks 10.9.3 x64; process backing paths, thread names, detached threads, other releases, and image comparison remain pending. Requires the exact-profile kernel text globals for complete classification.",
        },
        ExtractorDescriptor {
            id: "macos_tasks",
            description: "Enumerate BSD processes linked from the global macOS task queue.",
            state: ExtractorState::Implemented,
            limitations: "Walks the exact-banner ISF-described tasks queue, resolves task.bsd_info to proc, and reports PID, PPID, UID, GID, and process name. The initial profile path covers Mavericks 10.9.3 x64; standalone tasks without BSD records, other releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_psxview",
            description: "Compare active macOS process visibility across allproc and kernel hash/list views.",
            state: ExtractorState::Implemented,
            limitations: "Cross-checks process-structure addresses from allproc, the global tasks queue, the PID hash table, the process-group hash table, and session leaders. Membership is unknown when a view is incomplete, and per-view status is reported; discrepancy counts include only established membership disagreements or metadata conflicts. Other releases and image comparison remain pending; discrepancies are review leads rather than proof of concealment.",
        },
        ExtractorDescriptor {
            id: "macos_pid_hash",
            description: "Walk the profile-described macOS PID hash table.",
            state: ExtractorState::Implemented,
            limitations: "Walks pidhashtbl buckets and proc.p_hash chains with bounded counts, pointer validation, and cycle checks. The initial profile path covers Mavericks 10.9.3 x64; additional releases, image comparison, and historical exited processes remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_pgrp_hash",
            description: "Walk the profile-described macOS process-group hash table.",
            state: ExtractorState::Implemented,
            limitations: "Walks pgrphashtbl buckets, pgrp hash chains, and linked proc members with count, pointer, and cycle bounds. Reports process-group IDs and process metadata. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_sessions",
            description: "Walk the macOS session hash table and identify session leaders.",
            state: ExtractorState::Implemented,
            limitations: "Walks sesshashtbl buckets and session.s_hash chains, resolving s_leader process metadata. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_lsof",
            description: "List active macOS process file descriptors and recover vnode paths.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-banner ISF-described file descriptor, fileproc, fileglob, fileops, vnode, and mount structures. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending. Only active allproc processes are scanned; non-vnode descriptors are rendered by file type.",
        },
        ExtractorDescriptor {
            id: "macos_list_files",
            description: "Enumerate files reachable from active macOS mount vnode lists.",
            state: ExtractorState::Implemented,
            limitations: "Walks profile-described vnode TAILQs on each active mount and resolves parent paths with cycle bounds. The initial exact-symbol path supports Mavericks 10.9.3 x64; other releases and image comparison remain pending. Vnodes not reachable from active mount lists are not reported.",
        },
        ExtractorDescriptor {
            id: "macos_dump_file",
            description: "Export resident cached file pages from a selected active macOS vnode.",
            state: ExtractorState::Implemented,
            limitations: "Uses profile-described vnode UBC, memory-object, and vm_page layouts to export cached pages at file offsets. Missing pages are zero-filled and reported; the output is create-only. Initial profile coverage is Mavericks 10.9.3 x64, and broader macOS releases and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_recover_filesystem",
            description: "Recreate active vnode paths and export resident cached macOS files.",
            state: ExtractorState::Implemented,
            limitations: "Walks active mount vnodes once, recreates safe paths beneath an existing output directory, and exports resident UBC pages for regular files. Missing pages are zero-filled; resource forks and original metadata are omitted. Initial profile coverage is Mavericks 10.9.3 x64, with broader releases and image comparison pending.",
        },
        ExtractorDescriptor {
            id: "macos_list_zones",
            description: "Enumerate macOS allocator zones and count metadata.",
            state: ExtractorState::Implemented,
            limitations: "Traverses profile-described _first_zone or falls back to a fixed zone_array, reporting zone names, active/free counts, and element sizes. Requires exact-banner macOS symbols and captured x86_64 kernel page tables; initial profile support is Mavericks 10.9.3 x64 and image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "macos_dead_procs",
            description: "Recover candidate terminated process records from the macOS proc zone free list.",
            state: ExtractorState::Implemented,
            limitations: "Reads proc-sized free elements from the allocator free_elements chain and reports stale-prone PID, PPID, PGID, UID/GID, command, and state fields. Entries may be overwritten/reused and are candidates rather than proof of complete terminated processes. Requires exact-banner symbols and x86_64 kernel page tables; initial profile coverage is Mavericks 10.9.3 x64 and image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "macos_dead_vnodes",
            description: "Recover candidate freed vnode records from the macOS vnodes zone.",
            state: ExtractorState::Implemented,
            limitations: "Traverses free_elements of the profile-described vnodes zone and reports residual vnode metadata and reconstructed paths. Free structures may be stale/reused; parent paths may be incomplete. Requires exact-banner macOS symbols and x86_64 kernel page tables; initial profile support and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_dead_sockets",
            description: "Recover candidate freed socket records from the macOS socket zone.",
            state: ExtractorState::Implemented,
            limitations: "Reads residual Internet PCB endpoint/state data and AF_UNIX socket paths from socket-zone free elements. Freed metadata can be stale or reused. Requires exact-banner macOS symbols and x86_64 kernel page tables; initial profile support and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_kernel_tables",
            description: "Enumerate the macOS syscall and Mach trap handler tables.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-banner ISF-described arrays and exact kernel symbol matches. The initial profile path covers Mavericks 10.9.3 x64; kext attribution, other releases, and image comparison remain pending. Non-null handlers alone are not evidence of hooks.",
        },
        ExtractorDescriptor {
            id: "macos_kernel_apihooks",
            description: "Check XNU syscall and Mach trap handler entrypoints for early direct redirects.",
            state: ExtractorState::Implemented,
            limitations: "Scans table handlers and checks the first four x86_64 instructions for direct JMP/CALL redirects. Targets without exact kernel symbols are review leads; kext calls and incomplete symbols can appear similar. Kernel/kext-wide function scans, other architectures, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_check_fop",
            description: "Enumerate macOS VFS and vnode operation function pointers.",
            state: ExtractorState::Implemented,
            limitations: "Uses profile-described vfstbllist/vfsops and vnode operation vectors. Exact kernel symbols are named; kext attribution, additional releases, and image comparison remain pending. Non-null callbacks alone do not establish hooks.",
        },
        ExtractorDescriptor {
            id: "macos_check_mig_table",
            description: "Enumerate profile-described macOS MIG routine handlers and exact kernel symbol matches.",
            state: ExtractorState::Implemented,
            limitations: "Requires a profile-described mig_buckets entry layout and exact-banner ISF. Unresolved handlers are not proof of hooks; kext attribution, broader releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_check_syscall_shadow",
            description: "Disassemble supported macOS x86_64 syscall dispatch functions and detect RIP-relative references to noncanonical syscall tables.",
            state: ExtractorState::Implemented,
            limitations: "Initial exact-banner x86_64 ISF path follows Volatility 2's ADD/CMP pattern in unix_syscall_return, unix_syscall64, and unix_syscall up to thread_exception_return. Findings are candidates only; 32-bit layouts, broader releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_socket_filters",
            description: "Enumerate macOS socket filter registrations and callbacks.",
            state: ExtractorState::Implemented,
            limitations: "Walks the exact-banner ISF-described sock_filter_head list and checks Volatility's 15 callback members. The initial profile path covers Mavericks 10.9.3 x64; kext attribution, additional socket entries, other releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_trustedbsd",
            description: "Enumerate loaded macOS TrustedBSD policies and callback operations.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-banner ISF-described mac_policy_list, policy names, and mac_policy_ops function-pointer members. The initial profile path covers Mavericks 10.9.3 x64; kext attribution, other releases, and image comparison remain pending. Non-null callbacks are review leads and do not prove malicious hooks.",
        },
        ExtractorDescriptor {
            id: "macos_timers",
            description: "Enumerate macOS per-CPU clock timers and handler pointers.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-banner ISF-described real-time-clock timer queues and callback-entry fields with bounded reciprocal-link walks. The initial profile path covers Mavericks 10.9.3 x64; kext attribution, other releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_vfsevents",
            description: "Recover active process subscriptions to macOS VFS events.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-banner ISF-described watcher_table and the 13 event flags. The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending. Historical and terminated watchers are not recovered.",
        },
        ExtractorDescriptor {
            id: "macos_process_arguments",
            description: "Recover process argument strings through profile-described macOS x86_64 task page tables.",
            state: ExtractorState::Implemented,
            limitations: "Validated for Mavericks 10.9.3 x64 against Volatility 2 mac_psaux for processes in the allproc list. Only 64-bit user page tables are supported; unavailable pages, unsupported mappings, exited tasks outside allproc, malformed strings, and result bounds are reported rather than treated as empty arguments.",
        },
        ExtractorDescriptor {
            id: "macos_bash",
            description: "Recover timestamped shell history records from macOS Bash-family processes.",
            state: ExtractorState::Implemented,
            limitations: "Uses profile-described x86_64 task page tables and scans writable private regions of active bash, sh, and dash processes. The Bash history-entry layout is not corpus-validated; file-backed private mappings cannot always be distinguished. Memory scans are capped at 64 MiB per process and 20,000 entries; unreadable pages remain incomplete, and recovered commands may be stale.",
        },
        ExtractorDescriptor {
            id: "macos_bash_hash",
            description: "Recover Bash command-to-path hash-table records from macOS process memory.",
            state: ExtractorState::Implemented,
            limitations: "Scans writable private user regions for the Volatility 2 64-bucket hash-table layout and validates bucket chains, command strings, path-data pointers, and hit counts. Requires an exact-banner ISF and x86_64 process page tables. The initial profile path covers Mavericks 10.9.3; x86, additional Bash versions, heap-only discovery, and image comparison remain pending. Entries are cached command paths, not proof of successful execution.",
        },
        ExtractorDescriptor {
            id: "macos_process_environment",
            description: "Recover initial macOS process environment strings from profile-described user-stack memory.",
            state: ExtractorState::Implemented,
            limitations: "Validated on Mavericks 10.9.3 x64 against Volatility 2 mac_psenv: 50 active-process rows match exactly, while other populated rows can differ because Volatility may read runtime dynamic values and MAE reports the initial stack. This path does not scan runtime changes or shell-specific Bash variable tables. Only 64-bit user page tables are supported, and missing pages remain unavailable.",
        },
        ExtractorDescriptor {
            id: "macos_bash_env",
            description: "Compatibility name for the deprecated Volatility 2 mac_bash_env view, backed by the macOS process environment extractor.",
            state: ExtractorState::Implemented,
            limitations: "Reports initial-stack environment values through the existing macos_process_environment path. It does not reproduce Bash-specific runtime tables, and image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "macos_memory_regions",
            description: "Enumerate profile-described macOS vm_map ranges, protections, offsets, and sharing flags for active processes.",
            state: ExtractorState::Implemented,
            limitations: "Validated on Mavericks 10.9.3 x64. It reports map metadata and does not assert that all mapped pages are resident or provide backing-file paths. Malformed entry links and mismatched header counts preserve readable entries with incomplete status.",
        },
        ExtractorDescriptor {
            id: "macos_strings",
            description: "Extract captured physical strings and attribute them to macOS process virtual mappings.",
            state: ExtractorState::Implemented,
            limitations: "Attributes captured x86_64 process user mappings, loaded-kext ranges, and validated vm_kernel_stext..vm_kernel_etext kernel text through exact-profile page tables. Kernel data, uncaptured pages, other architectures, and image comparison remain pending; page and result bounds are reported.",
        },
        ExtractorDescriptor {
            id: "macos_dump_map",
            description: "Export one selected macOS process vm_map region through process page tables.",
            state: ExtractorState::Implemented,
            limitations: "Exports one selected x86_64 vm_map region up to 256 MiB and zero-fills unreadable pages with ranges reported. Automatic multi-region process dumps, other architectures, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_malfind",
            description: "Find executable macOS process mappings and read bounded process-memory samples.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-profile vm_map protections, per-process x86_64 page tables, and vm_object/vnode-pager traversal for backing paths; adds bounded x86_64 disassembly of 64-byte samples and optional candidate mapping dumps up to 256 MiB. Dumps require every byte to be readable and never overwrite existing files. The initial profile path supports Mavericks 10.9.3 x64; non-vnode pager attribution, other releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_dyld_maps",
            description: "Read loader-reported macOS image load addresses and paths from profile-selected task page tables.",
            state: ExtractorState::Implemented,
            limitations: "Validated against Volatility 2 mac_dyld_maps on Mavericks 10.9.3 x64. It decodes the versioned 64-bit dyld image-info structures found in that capture. Missing pages, invalid array entries, malformed paths, and declared-count mismatches remain incomplete; loader metadata does not establish residency or continued execution.",
        },
        ExtractorDescriptor {
            id: "macos_apihooks",
            description: "Inspect macOS dyld imports for redirected pointers and API entrypoint hooks.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86_64 images using LC_DYLD_INFO binding streams, bounded dependency ownership checks, and a small set of entrypoint redirect instructions. Chained fixups, threaded bind opcodes, non-dyld mappings, other architectures, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_ldrmodules",
            description: "Compare Mach-O headers found in macOS process vm_map ranges with the dyld image list.",
            state: ExtractorState::Implemented,
            limitations: "Exact-profile Mavericks 10.9.3 x64 path. vm_map-only paths resolve through readable vnode pagers; anonymous and other pager paths remain unavailable, and image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "macos_network",
            description: "Recover macOS TCP, UDP, raw-IP, and UNIX sockets with active-process owner and descriptor information.",
            state: ExtractorState::Implemented,
            limitations: "The initial path supports the exact Mavericks 10.9.3 x64 profile and combines global PCB lists/hash buckets with active process descriptor ownership and UNIX-domain paths. PID filtering applies to process-owned sockets; global records without an owner are included only without a PID filter. Stale records, incomplete descriptor tables, and other releases remain limitations.",
        },
        ExtractorDescriptor {
            id: "macos_routes",
            description: "Walk the profile-described macOS IPv4 route radix tree.",
            state: ExtractorState::Implemented,
            limitations: "Walks rt_tables[2] and bounded radix_node branches on the initial Mavericks 10.9.3 x64 profile. Reports route keys, gateways, interfaces, flags, packet counts, and raw XNU time fields; IPv6 routes, formatted expiration/delta parity, other releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_arp",
            description: "Walk macOS ARP neighbor entries and decode IPv4-to-link-layer mappings.",
            state: ExtractorState::Implemented,
            limitations: "Walks the ISF-described llinfo_arp list and linked route records on the initial Mavericks 10.9.3 x64 profile. Reports IPv4 keys, link-layer gateways, interfaces, and available counters; formatted time/expiry/delta, other releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "macos_list_raw",
            description: "Match raw sockets to owning macOS processes and file descriptors.",
            state: ExtractorState::Implemented,
            limitations: "Joins rawcb_list_head socket pointers to DTYPE_SOCKET descriptors from the active task queue on the initial Mavericks 10.9.3 x64 profile. Unmatched raw sockets and truncated lists are reported; other releases and image comparison remain pending.",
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
            description: "Recover timestamped shell history entries from Bash-compatible process heap records.",
            state: ExtractorState::Implemented,
            limitations: "Scans process leaders named bash, sh, or dash using the exact-release profile, mm_struct start_brk..brk heap range, and x86/x86_64 process page tables, matching Volatility 3's shell-name scope. Requires both a readable #timestamp string and a heap history-entry pointer to it. Heaps are capped at 64 MiB; missing pages remain incomplete. Other shells and history records outside this heap are not covered, and a recovered command does not prove successful completion.",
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
            limitations: "Supports x86 and x86_64 exact-release ISFs with a relocated tk_core symbol and signed 64-bit offs_real/offs_boot fields. It reports distinct time namespaces only when the task and time_namespace layouts are available; image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_kthreads",
            description: "Recover Linux kernel-thread candidates and profile-described kthread handler addresses.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 exact-release ISF or DWARF profiles with task_struct.mm and kthread.threadfn layouts. Core symbols require exact address matches; validated module ranges attribute module handlers on both architectures, and profile-described Elf32_Sym/Elf64_Sym tables resolve exact or function-range module names. Module symbol tables are bounded to 4,096 entries. Candidate versus active-list membership is reported, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_kallsyms",
            description: "Enumerate selected core, loaded-module, ftrace, and supported BPF symbols from Linux kallsyms; defaults to all sources and applies the result limit per source.",
            state: ExtractorState::Implemented,
            limitations: "Reads core symbols, loaded-module ELF names/addresses/sizes/types and export flags when profile-described tables are available, ftrace module-map/trampoline symbols, and modern bpf_ksym plus legacy bpf_prog_aux entries from x86 and x86_64 exact-release ISFs. x86 module export flags require profile-described kernel_symbol fields. Image comparison remains pending; older BPF programs without names are returned unnamed, and output is bounded.",
        },
        ExtractorDescriptor {
            id: "linux_vmcoreinfo",
            description: "Parse Linux VMCOREINFO key/value data from validated ELF notes.",
            state: ExtractorState::Implemented,
            limitations: "Scans bytes present in the image file and reports file offsets; Volatility scans translated-layer offsets. Missing pages and notes outside the file bytes are not reconstructed, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_elfs",
            description: "List mapped Linux ELF images and optionally reconstruct their PT_LOAD data.",
            state: ExtractorState::Implemented,
            limitations: "Emits each readable process VMA whose first four bytes are ELF magic, matching Volatility's listing predicate; stricter header and PT_LOAD/dynamic metadata status and diagnostics remain explicit. An optional output directory rebuilds PT_LOAD bytes with the existing Linux library-dump path, zero-filling and reporting unreadable chunks. The export concatenates segment memory rather than restoring file offsets, ELF sections, or relocations; Volatility image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "linux_fbdev",
            description: "Enumerate registered Linux fbdev devices and optionally dump raw pixel buffers.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-profile x86_64 registered_fb, fb_info, fb_fix_screeninfo, and fb_var_screeninfo layouts with validated kernel mappings. Raw buffers are capped at 128 MiB per device; PNG conversion and device/driver names are not included. Module-backed fbdev drivers, unusual pixel-format conversion, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "regex_scan",
            description: "Search mapped memory regions with a byte regular expression.",
            state: ExtractorState::Implemented,
            limitations: "Uses Rust regex syntax without look-around or backreferences. Matches cannot cross mapped memory-region boundaries, output bytes are context-limited, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "yara_scan",
            description: "Compile YARA rules with YARA-X and scan mapped memory-image chunks.",
            state: ExtractorState::Implemented,
            limitations: "Scans image-memory chunks, not OS-specific process VMA layers; addresses are physical where mapped. Matches crossing chunk boundaries require sufficient overlap, timeout applies per chunk, and YARA-X does not implement every YARA feature identically. Image comparison with Volatility is pending.",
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
            id: "linux_plthook",
            description: "Inspect Linux ELF PLT relocations for GOT targets outside executable mappings.",
            state: ExtractorState::Implemented,
            limitations: "Checks little-endian ELF32 R_386_JMP_SLOT and ELF64 R_X86_64_JUMP_SLOT relocations against the same ELF, main executable, and loaded transitive DT_NEEDED/SONAME dependency closure. Other architectures/relocations, unresolved dependency names, IFUNCs, JIT mappings, inaccessible pages, and image comparison remain limitations.",
        },
        ExtractorDescriptor {
            id: "linux_apihooks",
            description: "Inspect resolved Linux PLT targets for user-mode inline API redirects.",
            state: ExtractorState::Implemented,
            limitations: "Scans x86/x86_64 little-endian ELF PLT jump-slot targets for direct JMP/CALL, MOV-immediate/JMP, and PUSH/RET redirects into a different process mapping. Other symbol sources, instruction forms, architectures, incomplete mappings, and image comparison remain limitations; findings are review leads rather than proof of hooking.",
        },
        ExtractorDescriptor {
            id: "linux_ldrmodules",
            description: "Compare ELF mappings found in process VMAs with dynamic-loader link_map entries.",
            state: ExtractorState::Implemented,
            limitations: "Matches the two views by process and load address using readable ELF headers and profile-supported link maps. Differences are review leads, not proof of concealment; incomplete VMAs, mappings, or active-task coverage remain explicit and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_ptrace",
            description: "Recover active Linux ptrace tracer and tracee task relationships and flags.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-profile task_struct parent, ptrace, ptraced, and ptrace_entry fields. It relies on the verified active task list, reports unknown flag bits, and has not yet been image-compared with Volatility.",
        },
        ExtractorDescriptor {
            id: "linux_pidhashtable",
            description: "Enumerate Linux tasks through the initial PID namespace XArray IDR or a profile-described legacy pid_hash table.",
            state: ExtractorState::Implemented,
            limitations: "Selects an exact-profile XArray init_pid_ns IDR or legacy pid_hash/pidhash_shift layout with pid.numbers and upid.pid_chain; legacy table pointers must be directly mapped. Reports group_leader pointers when that task_struct field resolves. Radix-tree IDRs, nested PID namespaces, and image comparison with Volatility remain unsupported.",
        },
        ExtractorDescriptor {
            id: "linux_psxview",
            description: "Compare Linux task candidates with active task-list, initial PID-namespace PID-table, task_struct SLAB-cache, parent-pointer, thread-leader, and scheduler-pointer scan views.",
            state: ExtractorState::Implemented,
            limitations: "The task cache view requires the legacy SLAB task_struct cache and does not cover SLUB. Parent pointers are collected from active task rows, and leaders are collected from supported initial PID namespace XArray or legacy pid_hash views. Volatility's pool-signature psscan remains profile-dependent; radix-tree PID tables and nested namespaces are unsupported. A candidate absent from enumeration views can be stale, freed, hidden, or affected by incomplete capture data, so it is not proof of concealment.",
        },
        ExtractorDescriptor {
            id: "linux_check_afinfo",
            description: "Check initialized Linux network seq_operations handlers against core and module symbols.",
            state: ExtractorState::Implemented,
            limitations: "Supports modern >=4.18 x86 and x86_64 seq_operations globals. Older afinfo/file_operations layouts remain unsupported. Module core ranges are attributed on both architectures; profile-described Elf32_Sym/Elf64_Sym kallsyms resolve exact or function-range names when available. Non-exact core function addresses and image comparison remain pending. Unresolved pointers do not by themselves prove hooking.",
        },
        ExtractorDescriptor {
            id: "linux_check_fops",
            description: "Check file_operations handlers referenced by open files and mounted inodes against core and module code and symbols.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 exact profiles, recovered open-file descriptors, and mounted inode candidates. Profile-described Elf32_Sym/Elf64_Sym module kallsyms resolve exact or function-range names when matching module data is readable. Volatility's procfs/proc-net directory walks, kernel slab file-cache scan, and image comparison remain pending. Outside-range handlers are leads for review rather than proof of hooking.",
        },
        ExtractorDescriptor {
            id: "linux_check_inline_kernel",
            description: "Check core-kernel and recovered file-operation, procfs, network, and syscall handlers for inline redirects outside known kernel/module text.",
            state: ExtractorState::Implemented,
            limitations: "Scans bounded x86_64 core kallsyms prologues, modern network seq_operations, syscall tables, file_operations referenced by open files and mounted inodes, and proc_root procfs entries. proc_mnt, proc-net protocol collections, indirect-memory destinations, module function symbols, other architectures, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_hidden_modules",
            description: "List validated Linux module structures absent from the active modules list.",
            state: ExtractorState::Implemented,
            limitations: "Uses MAE's module structure scan and active-list comparison; Volatility's module-allocation bounds and cache-line alignment filters are not yet reproduced. Stale or freed structures can appear, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_modxview",
            description: "Compare Linux module candidates across the memory scan, active list, and sysfs.",
            state: ExtractorState::Implemented,
            limitations: "Combines memory-scanned module structures, their active-list membership, and sysfs module names. Reports raw module taint masks and decodes characters/descriptions when the matched ISF exposes a readable taint_flags table. Views are correlated by module name because the sysfs scan does not yet return module object addresses. Static taint fallback, broader profile coverage, and image comparison remain pending; stale module structures may appear.",
        },
        ExtractorDescriptor {
            id: "linux_check_modules",
            description: "Compare Linux sysfs module kobjects with the validated active modules list.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 profiles that describe module_kset, kset, kobject reference counts, and module_kobject. The traversal uses a validated kernel page-table root, is bounded, and requires a complete active list. It applies Volatility's reference-count threshold and compares module names; image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_netfilter",
            description: "Enumerate modern Linux IPv4/IPv6 network-namespace netfilter hook registrations.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports x86 and x86_64 exact-release profiles with modern per-network-namespace netfilter hook arrays. Older global/list layouts, ARP, bridge, DECnet, and per-device NETDEV hooks are unsupported. Exact core symbols and validated module core ranges are resolved; image comparison with Volatility is pending. An unresolved handler is an investigative lead, not proof of malicious activity.",
        },
        ExtractorDescriptor {
            id: "linux_process_spoofing",
            description: "Compare Linux executable path, argv[0], and task comm for process-name mismatches.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-profile mm_struct.exe_file, user argument, file, and dentry layouts. Only active process leaders are checked; path reconstruction does not fully reproduce per-process mount namespace and root-relative semantics. Mismatches are investigative leads, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_keyboard_notifiers",
            description: "Walk the Linux keyboard notifier chain and resolve core and module callback symbols.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 atomic notifier layouts, exact core matches, and module core-range attribution. Profile-described Elf32_Sym/Elf64_Sym module kallsyms resolve exact or function-range names when available. Image comparison remains pending; unresolved callbacks do not by themselves prove hooking.",
        },
        ExtractorDescriptor {
            id: "linux_check_creds",
            description: "Find active Linux tasks that share the same profile-described credential object.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact profile with task_struct.cred and cred layouts. Shared credentials can be normal for threads or deliberately shared processes; only verified active tasks are considered, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_check_idt",
            description: "Read Linux IDT gates and resolve exact core and module handler symbols.",
            state: ExtractorState::Implemented,
            limitations: "Supports profile-described x86 and x86_64 gates. It checks IDT vectors 0-19 and 128, resolves exact core symbols, and attributes handlers only to unique validated module ranges; profile-described Elf32_Sym/Elf64_Sym module kallsyms resolve exact or function-range names. Unresolved entries do not prove hooking, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_check_syscall",
            description: "Read Linux syscall handler tables and resolve handlers against exact-profile core symbols.",
            state: ExtractorState::Implemented,
            limitations: "Supports native x86 and x86_64 tables. It infers table lengths from profile metadata and neighboring symbols, parses matching captured unistd headers when their pages are resident, and otherwise infers names from recognized handler-symbol prefixes. Unresolved handlers are attributed to validated visible/unlisted module core ranges; profile-described Elf32_Sym/Elf64_Sym module kallsyms resolve exact or function-range names. Non-exact core function addresses and image comparison remain pending. Module scans can be incomplete; unresolved or unlisted-module handlers are review leads, not proof of hooking.",
        },
        ExtractorDescriptor {
            id: "linux_check_evt_arm",
            description: "Validate the 32-bit ARM high-vector SWI entry and vector_swi code signature.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release 32-bit ARM profile symbols, physical vector-page scanning, and conventional PAGE_OFFSET mappings. ARM LPAE/short-descriptor translation, VBAR relocation, KASLR, unsupported releases, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_check_syscall_arm",
            description: "Compare the 32-bit ARM sys_call_table with exact-profile kernel symbols.",
            state: ExtractorState::Implemented,
            limitations: "Derives a bounded syscall count from vector_swi and locates sys_call_table through conventional PAGE_OFFSET mappings. ARM page-table walking, KASLR, stripped/incomplete symbols, and image comparison remain pending; unresolved handlers are leads only.",
        },
        ExtractorDescriptor {
            id: "linux_check_tty",
            description: "Inspect Linux TTY line-discipline receive_buf callbacks against core symbols and loaded module ranges.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 ISFs with tty_drivers, tty_struct, and tty_ldisc layouts. Module-range coverage requires a matching complete active-module list; module kallsyms names require profile-described Elf32_Sym or Elf64_Sym layouts and are capped at 4,096 symbols per module. Callbacks outside known ranges are review leads, not proof of hooking. Image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_tracepoints",
            description: "Inspect Linux tracepoint probe callbacks, module ranges, and exact module symbols.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 ISFs that describe the tracepoint linker section and tracepoint/tracepoint_func layouts. Native pointer and PREL32 section slots are decoded from ISF metadata; profile-described Elf32_Sym/Elf64_Sym module kallsyms resolve exact or function-range callback names when readable. Core function symbols and image comparison remain pending. Probe arrays are bounded, and an unatttributed callback is not proof of hooking.",
        },
        ExtractorDescriptor {
            id: "linux_ftrace",
            description: "Inspect active Linux ftrace operations, callbacks, flags, and function filters.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 ISFs describing ftrace_ops_list, ftrace_ops, ftrace hash tables, and function entries. Walks are bounded and require valid mappings; profile-described Elf32_Sym/Elf64_Sym module kallsyms resolve exact or function-range callback and filtered-hook names when readable. Unfiltered hooks, non-exact core function addresses, and image comparison remain pending. Unrecognized callbacks are leads for review, not proof of malicious hooking.",
        },
        ExtractorDescriptor {
            id: "linux_perf_events",
            description: "Enumerate per-task Linux perf events and attached BPF program metadata.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 ISFs describing task_struct.perf_event_list, perf_event, PMU, and BPF program auxiliary layouts. Walks require validated task mappings and reciprocal list links; only validated recovered tasks are checked, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_ebpf",
            description: "Enumerate indexed Linux eBPF programs and decode their names, tags, and types.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 profiles with XArray-backed prog_idr and profile-described bpf_prog and bpf_prog_aux structures. Legacy radix-tree IDR and other architecture layouts, detached or unindexed programs, and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "linux_malfind",
            description: "Find active Linux process mappings with RWX, anonymous RX, or executable dirty pages.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-profile VMA layouts and supported x86/x86_64 process page tables for dirty-page checks. Reports indicators, not proof of injection; adds profile-width x86/x64 decoding for its bounded 64-byte previews and optional streamed VMA/page dumps. Unavailable pages are zero-filled and reported; image comparison with Volatility remains pending.",
        },
        ExtractorDescriptor {
            id: "linux_dmesg",
            description: "Recover Linux kernel messages from the profile-described printk buffer.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release DWARF or exact-banner ISF symbols and validated kernel address mappings. Legacy character buffers and Linux log/printk_log records are supported with a 16 MiB bound; records expose facility, severity, timestamp, caller where available, and split message lines. Profile-described legacy log indices and log_end rotate captured ring data; modern printk descriptor/data rings include committed and finalized records when layouts and runtime mappings validate, with subsystem/device lines when ISF character arrays are available. The modern page-table relocation path was validated on Ubuntu 6.5 x86_64. Ring consistency during concurrent writes, legacy captures without index metadata, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_slabinfo",
            description: "Summarize legacy Linux SLAB cache object and slab counts.",
            state: ExtractorState::Implemented,
            limitations: "Supports legacy SLAB cache_chain/kmem_list3 layouts from exact-release ISF or DWARF profiles on x86_64 and x86. The x86 kernel root is validated against the recovered init_task through captured page tables. SLUB is detected but not decoded; cache-object views are exposed through linux_dentry_cache and linux_vma_cache. SLAB object output has not been image-compared with Volatility.",
        },
        ExtractorDescriptor {
            id: "linux_dentry_cache",
            description: "Enumerate allocated dentry objects from the legacy Linux SLAB dentry cache.",
            state: ExtractorState::Implemented,
            limitations: "Walks allocated objects in full and partial dentry slabs using exact-release ISF or DWARF layouts; optional unallocated mode includes free objects from partial and free slabs. Recovers parent paths plus available inode metadata. SLUB, complete bodyfile formatting, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_iomem",
            description: "Walk the Linux kernel iomem_resource tree to report memory and I/O resource ranges.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact-release profile with the iomem_resource symbol and resource layout. Supports x86_64 and x86 32-bit PAE/non-PAE page walks; the x86 path validates its root against the recovered init_task bytes. The walk is bounded and detects repeated pointers; image comparison and other architectures remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_network_interfaces",
            description: "Recover Linux network interfaces and profile-described IPv4/IPv6 addresses across network namespaces.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release net_namespace_list, net, net_device, qdisc, and address-structure layouts on x86 and x86_64, with the kernel root validated against recovered init_task bytes. Absent IPv4/IPv6 layouts, unreadable addresses, duplicate links, and bounds remain explicit. Volatility row parity has not yet been image-compared.",
        },
        ExtractorDescriptor {
            id: "linux_netscan",
            description: "Recover profile-described Linux TCP, UDP, and raw-IP socket candidates together in one image pass.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release profile-described inet_sock layouts and optional TCP/UDP active-table validation, with process descriptor ownership when available. Covers IPv4/IPv6 TCP, UDP, and non-TCP/UDP Internet socket candidates on supported layouts; does not include AF_UNIX or packet sockets. Result caps apply independently to each protocol group, and image comparison with Volatility 2 linux_netscan is pending.",
        },
        ExtractorDescriptor {
            id: "linux_netstat",
            description: "Combine TCP, UDP, Unix-domain, and packet-socket candidates into one Linux network view.",
            state: ExtractorState::Implemented,
            limitations: "Shares one recovered process and descriptor scan across profile-described TCP/UDP/Unix sockets and the legacy global packet_sklist. Packet sockets are not scanned when only per-network-namespace lists are available. Result caps apply independently to each socket type; other network objects are omitted. Volatility 2 linux_netstat image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_sockstat",
            description: "List process-visible Linux sockets with profile-described family, type, protocol, state, and classic/eBPF filter metadata.",
            state: ExtractorState::Implemented,
            limitations: "Follows sockets exposed through process file descriptors and requires a compatible exact-release ISF or DWARF profile. Network namespace IDs, endpoint formatting for non-IP families, unreferenced sockets, and image comparison with Volatility remain pending; descriptor scan completeness bounds results.",
        },
        ExtractorDescriptor {
            id: "linux_sockscan",
            description: "Scan Linux memory for TCP, UDP, raw-IP, Unix-domain, and packet sockets in one table.",
            state: ExtractorState::Implemented,
            limitations: "The inet scan searches the image for profile-described socket candidates and can include sockets without process file descriptors; Unix sockets come from validated kernel tables; packet sockets use the legacy global packet_sklist. Signature scans use relocated sock.sk_destruct, socket_file_ops, and sockfs_dentry_operations symbols when the exact profile and object layouts are available. Process descriptor rows add other families when they are open. Modern per-network-namespace packet lists and exact Volatility image comparison remain pending.",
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
            id: "linux_proc_maps_rb",
            description: "Force traversal of profile-described Linux VMA red-black trees.",
            state: ExtractorState::Implemented,
            limitations: "Uses the exact-release profile's mm_struct.mm_rb and vm_area_struct.vm_rb layouts and reports missing/unsupported trees per process. It never falls back to legacy mmap lists or maple trees; results include VMA metadata only, not page residency or content. Image comparison with Volatility 2 linux_proc_maps_rb is pending.",
        },
        ExtractorDescriptor {
            id: "linux_proc_maps",
            description: "Force traversal of profile-described legacy Linux mm_struct.mmap linked lists.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release profile offsets for mm_struct.mmap and vm_area_struct.vm_next and reports missing/unsupported lists per process. It never falls back to red-black or maple trees; results include VMA metadata only, not page residency or content. Image comparison with Volatility 2 linux_proc_maps is pending.",
        },
        ExtractorDescriptor {
            id: "linux_vma_cache",
            description: "Enumerate allocated or SLAB-marked unallocated vm_area_struct cache objects.",
            state: ExtractorState::Implemented,
            limitations: "Reads the legacy vm_area_struct kmem_cache with exact-release profiles and profile-described VMA, mm, file, and dentry layouts. The shared SLAB walker validates x86 and x86_64 roots through captured page tables. SLUB and image comparison with Volatility remain pending; stale objects may lack owner and path metadata.",
        },
        ExtractorDescriptor {
            id: "linux_librarydump",
            description: "Rebuild loaded Linux ELF images from process PT_LOAD mappings.",
            state: ExtractorState::Implemented,
            limitations: "Concatenates PT_LOAD memory ranges in virtual-address order using a load bias inferred from the ELF header mapping; unreadable chunks are zero-filled and recorded. This does not restore file offsets, ELF section layout, or relocations. Image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "linux_procdump",
            description: "Rebuild the main executable ELF image for selected Linux processes.",
            state: ExtractorState::Implemented,
            limitations: "Uses profile-described mm_struct.start_code to locate the executable mapping, then rebuilds its PT_LOAD ranges. Unreadable chunks are zero-filled and recorded; file offsets, section layout, and relocations are not restored. Image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "linux_list_raw",
            description: "Match Linux packet sockets from the legacy kernel socket list to process descriptors.",
            state: ExtractorState::Implemented,
            limitations: "Walks only the legacy global packet_sklist with exact-profile x86_64 layouts and matches socket inode numbers to open file descriptors. Per-network-namespace socket lists, 32-bit layouts, promiscuous-mode interface checks, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_mount_cache",
            description: "Recover allocated or SLAB-marked unallocated Linux mount structures.",
            state: ExtractorState::Implemented,
            limitations: "Enumerates mount and vfsmount objects from the legacy mount or mnt_cache SLAB cache and readable active mnt_namespace.list chains or mounts RB trees after the shared walker validates x86 or x86_64 kernel page tables. Reports profile-available mount/parent IDs, namespace pointer/inode ID and active process owners, device major/minor and source, filesystem type, mount/superblock options, shared/master/unbindable fields, reconstructed paths, raw dentry addresses, and read-only state. Global SLUB cache scanning, propagate_from resolution, namespaces without active process owners, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_truecrypt_passphrase",
            description: "Recover cached TrueCrypt passphrase structures from active process heaps.",
            state: ExtractorState::Implemented,
            limitations: "Scans recovered [heap] VMAs for process leaders named truecrypt and validates the profile-independent pointer/MaxLength/Length structure used by Volatility 2. Only MaxLength 64 and heaps up to 64 MiB are covered; unsupported layouts, unreadable pages, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_process_hollow",
            description: "Compare mapped Linux executable functions with a known-good ELF file.",
            state: ExtractorState::Implemented,
            limitations: "Parses executable PT_LOAD segments and defined STT_FUNC symbols from the supplied ELF, then compares selected process mappings at a caller-provided base. Relocations, legitimate runtime patches, stripped binaries, unreadable pages, and binary-version differences can affect results; mismatches do not prove hollowing. Image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "linux_sk_buff_cache",
            description: "Recover packet bytes from allocated or SLAB-marked unallocated sk_buff objects.",
            state: ExtractorState::Implemented,
            limitations: "Reads contiguous sk_buff.data buffers from the legacy skbuff_head_cache and skbuff_fclone_cache using exact-release layouts. Packet files are bounded and never overwrite existing files. The shared SLAB walker validates x86 and x86_64 roots through captured page tables. SLUB, nonlinear fragment reconstruction, and Volatility comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_pkt_queues",
            description: "Export queued packet data from process-visible Linux socket receive and write queues.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-release socket and sk_buff layouts, recovered file descriptors, and kernel direct-map access. Only contiguous packet data is written; kernel-only sockets, nonlinear fragments, SLUB, 32-bit image validation, and Volatility comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_vma_yara_scan",
            description: "Scan bounded, readable Linux process VMAs using compiled YARA-X rules.",
            state: ExtractorState::Implemented,
            limitations: "Requires a supported exact-release x86/x86_64 process and VMA layout. VMAs larger than 64 MiB are skipped; readable runs in partially unreadable VMAs are scanned independently and marked incomplete. Matches do not cross VMA or unreadable-page boundaries, and chunk-boundary matches depend on overlap. Image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_dump_map",
            description: "Stream one Linux process VMA to disk and record unavailable page ranges.",
            state: ExtractorState::Implemented,
            limitations: "Requires a recovered process map and exact-profile process page-table metadata. Mappings are streamed in page-sized chunks; unavailable pages are zero-filled and reported in missing_ranges. Output size is limited by host filesystem capacity, and destination paths are never overwritten. The output is mapped bytes, not a reconstructed executable; image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_dump_maps",
            description: "Export all recovered VMAs for one Linux process as separate files.",
            state: ExtractorState::Implemented,
            limitations: "Uses the selected exact-profile VMA traversal and streams one file per recovered mapping. Unavailable pages are zero-filled and reported; output size is limited by host filesystem capacity. Existing output files are never overwritten, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_memmap",
            description: "Resolve Linux process VMA virtual addresses to page-table physical addresses.",
            state: ExtractorState::Implemented,
            limitations: "Walks exact-profile VMA regions and x86/x86_64 process page tables, including huge-page extents. The scan is bounded and reports unmapped entries plus whether the mapped byte is readable from the capture. It does not read page contents or reproduce every Volatility 2 memmap field; image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "linux_file_descriptors",
            description: "Enumerate process open-file descriptor tables using profile-described Linux kernel structures.",
            state: ExtractorState::Implemented,
            limitations: "Requires exact-release DWARF or exact-banner ISF layouts and readable kernel objects; absent or vmalloc-backed tables remain incomplete. Paths follow dentry and mount chains when metadata is available, but process-relative roots may differ and descriptor snapshots may be stale.",
        },
        ExtractorDescriptor {
            id: "linux_lsof",
            description: "List process-open files with inode type, permission mode, size, and device metadata.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-release DWARF or exact-banner ISF file-descriptor, thread-list, and inode layouts. The files-only filter includes regular files and retains unresolved inode types as incomplete; per-thread rows require complete thread-list recovery. Timestamps include raw Unix seconds/nanoseconds and Volatility-style UTC text at microsecond precision; image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "linux_kernel_opened_files",
            description: "Expose Linux process file references under the Volatility 2 kernel-opened-files plugin name.",
            state: ExtractorState::Implemented,
            limitations: "Reuses exact-profile process file-descriptor enumeration, but does not compare process-opened or VMA-backed dentries with the global dentry/slab cache, apply the plugin's dentry filters, or provide image comparison.",
        },
        ExtractorDescriptor {
            id: "linux_getcwd",
            description: "Recover each Linux task's current working directory from profile-described fs_struct.pwd.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 exact profiles with direct-map task and mount objects. Recovered task candidates include rows with unknown active-list membership, and missing dentry/mount pages leave paths unresolved; image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_info_regs",
            description: "Read saved x86 or x86_64 context-switch registers from each recovered task's kernel stack.",
            state: ExtractorState::Implemented,
            limitations: "Requires an exact x86 or x86_64 profile with task_struct.thread.sp0 and validated kernel page tables. These saved task registers are not live CPU state; recovered task candidates retain their active-list status, and image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_pscallstack",
            description: "Resolve saved Linux kernel-stack values against core and recovered module, BPF, and ftrace kallsyms.",
            state: ExtractorState::Implemented,
            limitations: "Scans x86_64 task stacks for process leaders and recovered user threads from profile-described thread_struct.sp through an inferred 16, 32, or 64 KiB aligned stack window. Recovered core, module, BPF, and ftrace kallsyms are merged by address before lookup. This is not a complete unwinder; values may be data or stale. Nonstandard stack layouts and image comparison with Volatility remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_process_stack",
            description: "Recover bounded user-mode frames from saved Linux task registers and user stacks.",
            state: ExtractorState::Implemented,
            limitations: "Supports active x86/x86_64 tasks with recovered saved user registers, user page tables, and a stack VMA, including threads with recovered group leaders. It follows preserved frame pointers and falls back to a bounded scan for direct E8 call return addresses. Indirect calls, full disassembly, symbolization, and Volatility's full stack heuristics remain pending.",
        },
        ExtractorDescriptor {
            id: "linux_route_cache",
            description: "Recover IPv4 destinations, gateways, and devices from the legacy Linux route cache.",
            state: ExtractorState::Implemented,
            limitations: "Only kernels exposing rt_hash_mask and rt_hash_table are supported; Linux removed the route cache in kernel 3.6. The x86 and x86_64 traversal is bounded and optional DNS resolution is not performed. Image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "linux_cpuinfo",
            description: "Report online Linux processor vendor and model identifiers from profile-described cpuinfo_x86 data.",
            state: ExtractorState::Implemented,
            limitations: "Supports x86 and x86_64 exact profiles with cpuinfo_x86 vendor/model fields and a validated kernel page-table root. Per-CPU extraction requires cpu_info and __per_cpu_offset; otherwise boot_cpu_data returns only processor 0. CPU bitmap handling is bounded and image comparison with Volatility is pending.",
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
            id: "linux_module_extract",
            description: "Reconstruct a loaded Linux module as a bounded ELF view, or export its core allocation as raw bytes.",
            state: ExtractorState::Implemented,
            limitations: "ELF is the default output and includes x86 ELF32 or ELF64 section bytes, a generated section table, and a bounded synthesized .symtab/.strtab from module kallsyms. Only named symbols mapped into recovered section ranges are included; binding and type are inferred, and relocations are not reconstructed. Unreadable ELF section pages are zero-filled and reported, which covers freed init sections. Four- or five-level x86_64 translation is selected from the validated direct-map base. Symbol scan status, truncation, and diagnostics are returned. Section sizes are inferred from adjacent section starts and the final size uses a 0x4000-byte estimate. Raw format preserves core-allocation bytes. Both paths require supported x86 or x86_64 profiles; candidates may be stale and requested bytes may be unreadable.",
        },
        ExtractorDescriptor {
            id: "linux_recover_fs",
            description: "Reconstruct mounted Linux regular files into a compressed archive.",
            state: ExtractorState::Implemented,
            limitations: "Uses exact-profile mounted dentry paths and resident XArray or radix-tree page-cache data. Missing pages are zero-filled and reported partial. Symlinks, special files, pathless inodes, hard-link identity, and original metadata are not preserved; each file is capped at 256 MiB and the archive data at 1 GiB. Image comparison with Volatility RecoverFs is pending.",
        },
        ExtractorDescriptor {
            id: "linux_tmpfs",
            description: "List recovered Linux tmpfs mounts or archive files from one selected mount.",
            state: ExtractorState::Implemented,
            limitations: "Uses the profile-described legacy SLAB mount/vfsmount cache and matches mounted dentry paths by mount object address. SLUB, broader current mount namespace enumeration, symlinks, special files, pathless inodes, and image comparison with Volatility remain unsupported.",
        },
        ExtractorDescriptor {
            id: "windows_command_lines",
            description: "Read Windows process command lines through supported PEB structures and process page tables.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 layouts from a matching kernel PDB; standalone CLI and MCP commands accept a PDB only after CodeView identity verification. XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. All referenced pages must be present in the image.",
        },
        ExtractorDescriptor {
            id: "windows_envars",
            description: "Read Unicode process environment blocks through supported Windows PEB structures and process page tables.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 layouts from a matching kernel PDB; standalone CLI and MCP commands accept a PDB only after CodeView identity verification. XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. Environment blocks are capped at 1 MiB and require a double-null terminator. Missing pages or invalid blocks remain incomplete. XP flat VMware reads without snapshot metadata are disclosed as a hypothesis.",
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
            id: "windows_shimcachemem",
            description: "Traverse the Windows ahcache memory AVL list and recover Shimcache records.",
            state: ExtractorState::Implemented,
            limitations: "The standalone memory-cache path is currently gated to Windows 11 24H2 build 26100 AMD64 with a matching kernel PDB. Record paths and last-modified times are returned when mapped; unavailable fields and partial AVL traversal remain explicit. Cache records do not prove successful execution.",
        },
        ExtractorDescriptor {
            id: "windows_shellbags",
            description: "Recover Windows Shellbag folder and file navigation records from per-user registry hives.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 plus the validated Windows 11 24H2 build 26100 registry path. Standard NTUSER.DAT and UsrClass.dat Shell/ShellNoRoam roots are scanned; unsupported ShellItem types, unreadable registry cells, and bounded traversal remain incomplete. Folder-navigation records do not prove file execution or successful access.",
        },
        ExtractorDescriptor {
            id: "windows_iehistory",
            description: "Recover resident Internet Explorer URL and DEST cache records, with opt-in LEAK and REDR scans.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 only. XP PAE or non-PAE mode is selected by validating the KPCR self pointer. Resident URL and DEST URL/title records are included; deleted LEAK and redirected REDR scans are opt-in. Full cached response bodies are not exported. Cache records can be stale and do not prove a user viewed or downloaded content; strings cut off by unmapped pages remain partial, and process walks that fail keep the scan incomplete.",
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
            description: "Compare file-backed Windows PE images with membership in the three process PEB loader lists.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 layouts derived from a matching kernel PDB; the standalone CLI and MCP accept a PDB only after CodeView identity verification. XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. Compares file-backed VADs with valid PE headers against InLoadOrder, InMemoryOrder, and InInitializationOrder lists. Private or manually mapped images, unsupported VAD layouts, kernel drivers, and image comparison are outside this extractor; unreadable VAD or PE data makes the result incomplete.",
        },
        ExtractorDescriptor {
            id: "windows_kernel_modules",
            description: "Enumerate linked Windows kernel drivers through validated KDBG or PDB-derived list state.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 uses KDBG scanning validated through the System page tables; XP SP3 x86 selects PAE or non-PAE by validating the KPCR self pointer before following KDBG; supported AMD64 builds use matching PDB-derived module-list offsets (validated on Windows 10 build 19041 and Windows 11 build 26100). The standalone CLI and MCP accept a PDB only after CodeView identity verification. Reports linked drivers and does not find unlinked or unloaded drivers; XP flat VMware page-frame reads are disclosed as a hypothesis when no snapshot map exists.",
        },
        ExtractorDescriptor {
            id: "windows_modscan",
            description: "Pool-scan MmLd allocations for validated AMD64 kernel loader entries.",
            state: ExtractorState::Implemented,
            limitations: "Supports Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed layouts plus AMD64 PDB-derived _POOL_HEADER/_KLDR_DATA_TABLE_ENTRY layouts. Applies the Volatility minimum pool size and nonpaged/free PoolType constraints; the legacy XP x86 path also enforces PoolIndex < 5. XP validates PAE/non-PAE mode through the KPCR self pointer. Reports candidate module metadata and PsLoadedModuleList membership; stale or freed allocations can remain, list absence alone is not proof of malicious activity, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_kdbgscan",
            description: "Scan AMD64 memory for KDBG candidates or recover XP x86 KDBG through the validated KPCR chain.",
            state: ExtractorState::Implemented,
            limitations: "AMD64 reuses the bounded physical KDBG owner-tag scan and checks candidates against PID 4 virtual mappings; XP SP3 x86 follows the active KPCR.KdVersionBlock chain rather than exhaustively scanning physical candidates. Other x86 builds, Windows 8+ encoded KdCopyDataBlock signatures, profile suggestions, and image comparison are pending; a physically plausible candidate does not establish active kernel state.",
        },
        ExtractorDescriptor {
            id: "windows_info",
            description: "Report symbol-backed Windows kernel and operating-system metadata.",
            state: ExtractorState::Implemented,
            limitations: "AMD64 images require an identity-matched kernel PDB, validated PID 4 page tables, readable KDBG/KPCR structures, and PDB-described KUSER_SHARED_DATA fields. Reports kernel base, DTB, system time, Windows version/build, product type, system root, processor count, machine type, PE metadata, and source addresses. Volatility layer dependency names, NTBuildLab/CSDVersion, x86 layouts, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_idt_gdt",
            description: "Decode the XP x86 Interrupt Descriptor Table and Global Descriptor Table.",
            state: ExtractorState::Implemented,
            limitations: "Reads the XP SP3 fixed KPCR IDT/GDT pointers and decodes CPU 0's 256 IDT and 128 GDT entries. IDT owner attribution uses linked kernel modules but omits PE section attribution; Windows 7 x86, other x86 builds, AMD64, additional CPUs, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_kernel_module_dump",
            description: "Export a loaded AMD64 Windows kernel module's virtual image with a missing-page manifest.",
            state: ExtractorState::Implemented,
            limitations: "Uses System process page tables and a validated linked-module list. Unreadable 4 KiB ranges are zero-filled and reported by the adjacent manifest. The output follows in-memory virtual image layout, not PE disk-file layout; only supported AMD64 Windows layouts and modules up to 256 MiB are supported.",
        },
        ExtractorDescriptor {
            id: "windows_driver_objects",
            description: "Scan protected Windows driver pool allocations for validated Driver objects.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus AMD64 matching-PDB paths with usable pool, object-header, driver, and driver-extension layouts. XP selects PAE or non-PAE only after validating the KPCR self pointer. Pool candidates can be stale or freed and do not prove current loaded-driver membership; compare their DriverStart fields with the linked kernel-module list. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis; image comparison across PDB-backed builds remains pending.",
        },
        ExtractorDescriptor {
            id: "windows_device_tree",
            description: "Walk recovered Windows Driver objects and their device/attachment chains.",
            state: ExtractorState::Implemented,
            limitations: "Uses AMD64 matching-PDB layouts when driver, device, object-header, and Unicode fields are available and pass bounds checks. Reuses protected Driver pool candidates, validates DEVICE_OBJECT type/size and driver ownership, and bounds NextDevice/AttachedDevice traversal. Pool objects can be stale or freed; object names are optional and image comparison across Windows builds is pending.",
        },
        ExtractorDescriptor {
            id: "windows_driver_irp",
            description: "Inspect Windows Driver objects' 28 IRP major dispatch routines.",
            state: ExtractorState::Implemented,
            limitations: "Decodes Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-derived AMD64 _DRIVER_OBJECT offsets for supported builds. Pool candidates may be stale or freed; module attribution uses the linked kernel-module list, and exact function names are resolved only from the kernel PDB. Broader layouts and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_driver_module",
            description: "Associate recovered Windows Driver objects with loaded kernel-module ranges.",
            state: ExtractorState::Implemented,
            limitations: "Joins supported Driver object pool candidates to the linked kernel-module list by DriverStart address. Pool objects can be stale or freed, and a range match is not proof of an active driver. Supported layouts and image comparison follow the source extractors; Volatility 2's optional single-address query is not implemented.",
        },
        ExtractorDescriptor {
            id: "windows_handles",
            description: "Enumerate process handles and object types using fixed Windows 7/XP layouts or supported AMD64 PDB layouts.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 handle/object layouts from matching kernel PDBs (validated on raw Windows 10 build 17134, Windows 10 build 19041, and Windows 11 build 26100). Standalone CLI and MCP commands accept a PDB only after CodeView identity verification. Raw images resolve ObHeaderCookie and ObTypeIndexTable through the uniquely validated PDB-matched kernel base; crash dumps use the KDBG kernel base. XP selects PAE or non-PAE only after validating the KPCR self pointer; flat VMware page-frame reads may rely on an explicitly disclosed hypothesis. Windows transition pages are read when captured. Object-header names, FILE_OBJECT paths, and registry-key paths are reported when their backing structures are readable; malformed or unmapped name records remain unavailable. Unreadable tables, bounded inline arrays, and unresolved objects remain partial.",
        },
        ExtractorDescriptor {
            id: "windows_files",
            description: "Scan protected Windows kernel pools for FILE_OBJECT candidates and names.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-derived AMD64 paths validated on Windows 10 builds 17134 and 19041 and Windows 11 24H2 build 26100; standalone CLI and MCP commands accept a PDB only after CodeView identity verification. XP selects PAE or non-PAE only after validating the KPCR self pointer. Pool objects can be stale or freed and do not prove a file is currently open; device and file names may be unavailable when their kernel pages are absent. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_mftscan",
            description: "Carve NTFS MFT records and parse resident filename and timestamp attributes.",
            state: ExtractorState::Implemented,
            limitations: "Parses resident STANDARD_INFORMATION and FILE_NAME metadata, bounded resident $DATA previews and hashes, and nonresident $DATA sizes. Full resident values can be requested as Base64 up to a 16 MiB scan-wide cap; nonresident data runs and full timeline output are not recovered. Carved records may be stale or smeared. Volatility image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "timeliner",
            description: "Order recovered Windows, Linux, and macOS timestamps into a forensic timeline.",
            state: ExtractorState::Implemented,
            limitations: "Aggregates Windows MFT, registry, thread, unloaded-module, network, and session timestamps; Linux Bash history, boot time, profile-described active task creation times, and open-file inode access/change/modification timestamps; and macOS Bash history. Other Linux/macOS timeline sources remain pending. Recovered artifacts can be stale or smeared; incomplete source plugins keep the timeline incomplete, and image comparison with Volatility Timeliner is pending.",
        },
        ExtractorDescriptor {
            id: "windows_threads",
            description: "Scan ETHREAD candidates and enumerate active process thread lists where supported.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-derived active-thread lists on supported AMD64 builds (validated on Windows 10 builds 17134, 19041, and Windows 11 build 26100); standalone CLI and MCP commands accept a PDB only after CodeView identity verification. PDB results preserve StartAddress and Win32StartAddress separately and retain forward-reachable entries with malformed reciprocal links or CIDs that disagree with the containing process list; these anomalies mark the list incomplete and expose the list PID and raw CID agreement flag. Pool candidates can be stale or freed and are not always validated against owning process thread lists; thread start and exit times can be zero or unavailable. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_suspended_threads",
            description: "Identify non-terminated Windows threads with a nonzero suspend count.",
            state: ExtractorState::Implemented,
            limitations: "Uses nested ETHREAD/KTHREAD offsets from a matching AMD64 PDB; fixed layouts and module/symbol attribution are not included. Suspended threads are triage leads, not proof of malicious activity. Image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "windows_orphan_kernel_threads",
            description: "Find kernel thread pool candidates whose starts are outside loaded modules.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 pool scans only. Requires an active owner process whose PID is 4 or whose parent is PID 4, skips candidates with a nonzero exit time, and checks start addresses against loaded module ranges. Matching PDB pool scans, inactive owners, exact thread state, and symbol attribution are pending; pool candidates can be stale or freed. Image comparison with Volatility is pending.",
        },
        ExtractorDescriptor {
            id: "windows_debugregisters",
            description: "Inspect AMD64 thread debug registers and their file-backed VAD mappings.",
            state: ExtractorState::Implemented,
            limitations: "Matching PDB-derived AMD64 only. Reports DR0-DR3 values that map into file-backed process VADs; module and symbol attribution and image comparison with Volatility are pending. Findings are triage leads, not proof of malicious activity.",
        },
        ExtractorDescriptor {
            id: "windows_suspicious_threads",
            description: "Check thread start addresses against their owning process VADs.",
            state: ExtractorState::Implemented,
            limitations: "PDB-derived AMD64 only. Flags non-file-backed VADs and protections other than PAGE_EXECUTE_WRITECOPY. Executable-path mismatch and image comparison with Volatility remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_mutants",
            description: "Scan protected Windows kernel pools for named KMUTANT objects.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus AMD64 matching-PDB paths with usable pool, object-header, mutant, and name-info fields. XP PAE or non-PAE mode is selected by validating the KPCR self pointer. Pool objects can be stale or freed and do not prove that a mutex remains active; owner-thread/CID fields are optional when the thread pages are unavailable. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis; image comparison across PDB-backed builds remains pending.",
        },
        ExtractorDescriptor {
            id: "windows_registry_hives",
            description: "Scan Windows kernel pools for validated registry hive candidates and names.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed scans plus supported Windows 8.1+ AMD64 PDB-derived pool-table and hive-list paths (validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100). XP selects PAE or non-PAE only after validating the KPCR self pointer and uses that mode for hive names, reverse mappings, and active-list reads. CMHIVE pool candidates may be stale or freed; active hive-list membership requires a fully mapped reciprocal list. Names and kernel virtual aliases are optional when pages are unavailable. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_hivelist",
            description: "Return Windows registry hive candidates verified as active HiveList members.",
            state: ExtractorState::Implemented,
            limitations: "Filters recovered hives by validated active HiveList membership. If the full reciprocal list walk is incomplete, results remain incomplete; Windows 7/XP and supported AMD64 PDB layouts are covered, with image comparison pending.",
        },
        ExtractorDescriptor {
            id: "windows_hivescan",
            description: "Scan Windows pool allocations for validated registry hive candidates.",
            state: ExtractorState::Implemented,
            limitations: "Forces pool or big-pool candidate scanning and does not substitute direct active-list enumeration. CMHIVE candidates may be stale or freed; supported fixed/PDB layouts and image comparison remain partial.",
        },
        ExtractorDescriptor {
            id: "windows_dump_registry",
            description: "Export recovered Windows registry base blocks and stable hive storage to files.",
            state: ExtractorState::Implemented,
            limitations: "Uses the same supported Windows 7/XP fixed layouts and AMD64 PDB-derived hive map layouts as registry key traversal. Volatile storage and transaction-log replay are omitted; a hive is written only when its complete stable storage is readable, and deleted/stale cells may remain.",
        },
        ExtractorDescriptor {
            id: "windows_registry",
            description: "Walk Windows registry hive cells to recover a requested key, subkeys, and values.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus supported AMD64 registry layouts derived from a matching kernel PDB (validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100); XP selects PAE or non-PAE only after validating the KPCR self pointer. Requires readable HHIVE maps and registry cells. Recursive traversal is capped at 32 levels and reports when deeper child keys remain; result count is separately bounded. Windows version 5 big-data chains up to 64 KiB are reconstructed with count and length checks. Larger values, malformed chains, and absent cell pages remain incomplete; recovered/deleted cells do not prove current registry state. XP flat VMware offsets without snapshot metadata are a disclosed hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_amcache",
            description: "Recover program, file, and driver evidence from known Amcache registry branches.",
            state: ExtractorState::Implemented,
            limitations: "Reuses the supported Windows 7/XP registry layouts and PDB-derived AMD64 hive traversal, validated on Windows 10 builds 17134/19041 and Windows 11 build 26100. Checks Windows 8 File/Programs and Windows 10 InventoryApplication, InventoryApplicationFile, and InventoryDriverBinary schemas, but does not yet decode every field or Amcache schema. Missing hives and incomplete cell/depth walks are disclosed; image comparison is pending, and Amcache records do not prove execution.",
        },
        ExtractorDescriptor {
            id: "windows_scheduled_tasks",
            description: "Recover task paths and linked registry records from Windows TaskCache.",
            state: ExtractorState::Implemented,
            limitations: "Traverses bounded SOFTWARE TaskCache\\Tree and TaskCache\\Tasks keys and links recovered GUIDs. Decodes executable, COM-handler, email, and message-box actions, common trigger types, and DynamicInfo timestamps; unusual payload variants remain raw with diagnostics. Task XML/runtime cross-checks, full schema parity, and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_certificates",
            description: "Recover Windows certificate-store records and optionally export certificate blobs.",
            state: ExtractorState::Implemented,
            limitations: "Traverses bounded SYSTEM and SOFTWARE Microsoft\\SystemCertificates keys, decodes friendly names and certificate data, and computes SHA-256 hashes. User stores, issuer/validity/chain analysis, data above the registry read bound, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_dumpcerts",
            description: "Scan memory for DER-encoded X.509 certificates and PKCS private-key candidates.",
            state: ExtractorState::Implemented,
            limitations: "Default mode scans supported Windows process VADs; --physical scans mapped image bytes. Requires Windows 7/XP VAD layouts or supported PDB-derived AMD64 data; unreadable/oversized VADs and a 1 GiB total scan cap are reported. DER prefix/length checks do not fully validate certificates or keys; OpenSSL subject parsing and image comparison are pending. Optional candidate exports use exclusive file creation.",
        },
        ExtractorDescriptor {
            id: "windows_getcellroutine",
            description: "Check registry hive GetCellRoutine handlers against loaded kernel modules.",
            state: ExtractorState::Implemented,
            limitations: "PDB-derived AMD64 only. Handler attribution uses kernel-module address ranges instead of exact function symbols; unresolved addresses can reflect missing modules or pages. XP layouts and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_hollow_processes",
            description: "Compare Windows process image base, section base, executable VAD protections, and PEB loader modules.",
            state: ExtractorState::Implemented,
            limitations: "Supports Windows 7 SP1 x64 and matching PDB-derived AMD64 layouts. Uses Volatility's three-loader-entry/five-VAD minimum evidence filter. Image comparison is pending; mismatches can also reflect capture smear or teardown and do not prove hollowing.",
        },
        ExtractorDescriptor {
            id: "windows_processghosting",
            description: "Find process image FILE_OBJECT pointers that are null or marked for deletion.",
            state: ExtractorState::Implemented,
            limitations: "Matching AMD64 PDB layouts only. Checks active processes' EPROCESS.ImageFilePointer and FILE_OBJECT.DeletePending state plus recovered file-backed VAD control areas for DeletePending/DeleteOnClose. VADs without a readable mapped-file name or supported subsection/control-area chain remain unchecked; other layouts and image comparison with Volatility are pending. Findings are triage leads.",
        },
        ExtractorDescriptor {
            id: "windows_peb_masquerade",
            description: "Compare Windows process names and image paths across EPROCESS, audit, and PEB sources.",
            state: ExtractorState::Implemented,
            limitations: "PDB-derived AMD64, Windows 7 SP1 x64, and XP SP2/SP3 x86 PEB layouts are supported. SeAuditProcessCreationInfo needs matching PDB type layouts. PEB Length/MaximumLength mismatches are evidence of inconsistency, not proof of masquerading; image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_pedump",
            description: "Reconstruct an in-memory PE image at a requested process virtual base.",
            state: ExtractorState::Implemented,
            limitations: "AMD64 process page tables and PE32/PE32+ headers are supported. Requires a caller-supplied base; module discovery, x86 process page tables, kernel-module mode, and image comparison are pending. Unreadable pages are zero-filled and reported; loader/runtime modifications mean the output is not a byte-identical disk image.",
        },
        ExtractorDescriptor {
            id: "windows_procdump",
            description: "Automatically dump Windows process executables using PEB.ImageBaseAddress.",
            state: ExtractorState::Implemented,
            limitations: "AMD64 process page tables only; relies on a readable PEB.ImageBaseAddress and the mapped-image reconstruction backend. x86, non-executable process images, missing-page recovery parity, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_notepad",
            description: "Recover candidate unsaved text from Windows XP Notepad heap allocations.",
            state: ExtractorState::Implemented,
            limitations: "Walks only XP SP3 x86 default-heap segments using profile-backed offsets and the extra-entry flag; candidates may be stale or unrelated to the current edit buffer. XP SP2, Windows 2003, newer heap layouts, alternate heaps, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_dlldump",
            description: "Discover loader-listed Windows DLLs and export their in-memory PE images.",
            state: ExtractorState::Implemented,
            limitations: "Composes supported PEB loader-list enumeration with the AMD64 in-memory PE dumper. Supports PID, exact-base, and regex filters. x86, manually mapped/unlinked modules, disk-layout reconstruction, and image comparison are pending; unavailable pages are zero-filled and recorded in per-file manifests.",
        },
        ExtractorDescriptor {
            id: "windows_sessions",
            description: "List Windows process session IDs, session names, and environment-derived user context.",
            state: ExtractorState::Implemented,
            limitations: "Uses validated active EPROCESS membership when available and reads USERNAME, USERDOMAIN, SESSIONNAME, and creation time from supported process layouts. Session IDs use identity-matched PDB layouts, pinned Windows 7 SP1 x64 offsets, and the upstream offset-8 fallback on Windows 11 24H2; fixed XP session-space reads, GUI session-space enumeration, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_windowstations",
            description: "Find named Windows window-station objects from tagged GUI pool allocations.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 only, with an identity-matched win32k PDB containing tagWINDOWSTATION. Reverse-maps Wind pool candidates through PID 4 page tables and validates session IDs and object-header names. Only the System address space is covered, so stations in other sessions and image comparison remain pending; pool candidates can be stale or freed.",
        },
        ExtractorDescriptor {
            id: "windows_desktops",
            description: "Traverse GUI window stations and desktops and attribute desktop threads to recovered processes.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 only, with an identity-matched win32k PDB containing tagWINDOWSTATION, tagDESKTOP, tagTHREADINFO, and tagPROCESSINFO. Follows station desktop lists and reciprocal PtiList links through PID 4 page tables. Other sessions, pool-only desktop recovery, unknown EPROCESS owners, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_deskscan",
            description: "Scan Desk-tagged Windows GUI pool allocations and recover desktop/session/process metadata.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 only, with an identity-matched win32k PDB. Places tagDESKTOP objects from Desk pool allocations, then validates object-header names and parent window-station pointers. Only PID 4 mappings are considered, only the first PtiList owner is attributed, and pool candidates may be stale or freed; other sessions and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_windows",
            description: "Enumerate GUI windows by desktop and attribute each window to a recovered process.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 only, with identity-matched win32k GUI layouts. Walks the top-level window tree through next/child pointers, validates each window's desktop link, reads bounded titles and window procedures, and maps THREADINFO to recovered EPROCESS records. Other sessions and image comparison remain pending; damaged links can truncate the tree.",
        },
        ExtractorDescriptor {
            id: "windows_screenshot",
            description: "Render bounded labeled PNG pseudo-screenshots from recovered visible Windows windows.",
            state: ExtractorState::Implemented,
            limitations: "Draws visible window and client rectangles and titles, not application framebuffer pixels. Requires recovered geometry/style fields and the Windows 7 SP1 x64 identity-matched win32k PDB; dimensions and desktop count are bounded, other releases/sessions and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_gui_sessions",
            description: "Group recovered Windows GUI stations, desktops, and desktop-thread owners by session ID.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 only, using PID 4 station/desktop mappings. This is a partial GUI session inventory: it does not enumerate _MM_SESSION_SPACE fields, paged-pool ranges, session images, or all processes in each session; pool candidates may be stale and image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "windows_wintree",
            description: "Display recovered Windows GUI windows as a parent/child tree.",
            state: ExtractorState::Implemented,
            limitations: "Uses the Windows 7 SP1 x64 GUI window traversal and identity-matched win32k layouts. Parent/depth represent the recovered spwndChild/spwndNext walk; other sessions and image comparison remain pending, and damaged links can truncate the tree.",
        },
        ExtractorDescriptor {
            id: "windows_callbacks",
            description: "Enumerate Windows kernel notification and bugcheck callback registrations.",
            state: ExtractorState::Implemented,
            limitations: "Matching AMD64 PDB-backed process/thread/image notification arrays, bugcheck and legacy/modern registry callbacks, plus bounded IoFs/IoSh/Cbrb/DbCb/Pnp pool scans. The standalone CLI and MCP accept a PDB only after CodeView identity verification. DbgkLkmdRegisterCallback, x86 layouts, and image comparison are pending. Pool rows can be stale/freed and do not establish behavior or execution.",
        },
        ExtractorDescriptor {
            id: "windows_joblinks",
            description: "Enumerate Windows job objects and their linked processes.",
            state: ExtractorState::Implemented,
            limitations: "Requires an identity-matched AMD64 kernel PDB with complete _EPROCESS/_EJOB layouts and readable PID 4 page tables; standalone CLI and MCP commands accept a PDB only after CodeView identity verification. Validates ProcessListHead links, owning-job pointers, PIDs, cycles, and member bounds. Process session IDs, image paths, x86/fixed-layout fallbacks, and image comparison are pending; process/job membership does not establish behavior.",
        },
        ExtractorDescriptor {
            id: "windows_auditpol",
            description: "Decode configured Windows audit categories from SECURITY\\Policy\\PolAdtEv.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 only. Reads the REG_NONE policy blob from a discovered SECURITY hive; an incomplete overall registry scan is reported separately from target-key decoding. Configured audit settings do not prove that events were generated or retained. XP flat VMware offsets without snapshot metadata are a disclosed hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_privileges",
            description: "Recover process token privilege presence and enabled state from fixed Windows 7/XP layouts or matching AMD64 PDB layouts.",
            state: ExtractorState::Implemented,
            limitations: "Fixed layouts support Windows 7 SP1 x64 and XP SP3 x86; other AMD64 layouts require a verified matching kernel PDB. XP validates PAE/non-PAE mode through the KPCR self pointer and decodes the variable LUID_AND_ATTRIBUTES array. Emits named privilege LUIDs 2 through 36 and preserves per-process read failures and active-list membership. Primary-token state does not prove per-thread effective privileges or that a privilege was exercised.",
        },
        ExtractorDescriptor {
            id: "windows_sids",
            description: "Recover process primary-token user and group SIDs with raw group attributes.",
            state: ExtractorState::Implemented,
            limitations: "Fixed layouts cover Windows 7 SP1 x64 and XP SP2/SP3 x86; other AMD64 builds require a matching kernel PDB. XP validates PAE/non-PAE mode from the KPCR self pointer. When an EPROCESS virtual address is unavailable, the token fast reference can be read from the validated process candidate's file offset. Well-known SID names and common domain RID names are included; ProfileList user names are resolved when SOFTWARE hive cells are readable; custom service and group names may remain unknown. Primary-token groups do not establish thread impersonation identity, and processes outside a complete active-process list may be stale. PDB-derived layouts were validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100; fixed-layout image comparison remains pending.",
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
            id: "windows_gahti",
            description: "Read USER handle type metadata from the Windows GAHTI table.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 only. Requires the identity-matched win32k PDB to describe tagHANDLETYPEINFO and a PID 4 mapping of the session-zero GUI .rdata section. It validates the GAHTI candidate using the TYPE_FREE and TYPE_WINDOW allocation tags, then reports type names, allocation tags, destroy routines, and flags; it does not inspect individual USER handles, cover other sessions, or include image-comparison evidence.",
        },
        ExtractorDescriptor {
            id: "windows_userhandles",
            description: "Enumerate entries from the Windows USER shared handle table.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 session-zero table only. Resolves tagSHAREDINFO in the mapped win32k .data section using an identity-matched PDB, validates the server-info table byte/count relationship, and decodes _HANDLEENTRY records. It reports object and owner pointers without resolving PID/TID ownership; other sessions, broader layouts, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_clipboard",
            description: "Recover Windows GUI clipboard formats and bounded content.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 session-zero GUI mapping only. Joins window-station tagCLIP formats with matched TYPE_CLIPDATA USER handles using identity-matched win32k PDB layouts. Exports at most 16 MiB per object and 64 MiB total; other sessions, delayed-rendered data, owner attribution, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_gditimers",
            description: "Enumerate GUI timer handles, intervals, callbacks, and recovered owners.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 session-zero USER handle table only. Reads TYPE_TIMER objects using the identity-matched tagTIMER, tagTHREADINFO, and tagPROCESSINFO layouts. Reports GUI-thread pointers but not thread IDs; process ownership is limited to recovered EPROCESS objects. Other sessions, freed timer recovery, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_eventhooks",
            description: "Enumerate WinEvent hooks, callback offsets, targets, and recovered owners.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 session-zero USER handle table only. Reads TYPE_WINEVENTHOOK objects and their tagTHREADINFO owners from identity-matched PDB layouts; owner IDs require the matching kernel PDB and recovered process list. Global atom module names, other sessions, freed handle recovery, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_messagehooks",
            description: "Traverse desktop and GUI-thread message-hook chains.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 session-zero desktop/thread hook arrays only. Walks PDB-described fsHooks and aphkStart arrays and follows tagHOOK.phkNext; callback offsets and module indexes are reported, but ihmod-to-DLL translation and other sessions remain pending. Image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "windows_editbox",
            description: "Recover text, undo buffers, password markers, and ListBox items from GUI controls.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 only. Identifies Edit/ListBox windows by uniquely resolved string-atom class names, then reads the Volatility Vista/Windows 7 x64 control layouts through the owning process page table. Edit/list content is bounded to one MiB per field and 32 MiB total; other sessions, unresolved atom names, direct export, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_bigpools",
            description: "Enumerate Windows big-page pool allocations from PoolBigPageTable.",
            state: ExtractorState::Implemented,
            limitations: "Currently requires an identity-matched AMD64 kernel PDB describing PoolBigPageTable, PoolBigPageTableSize, and _POOL_TRACKER_BIG_PAGES, plus validated PID 4 page tables. The standalone CLI and MCP accept a PDB only after CodeView identity verification. The table is capped at one million entries and 64 MiB; x86 layouts and image comparison are pending. Entries can be freed or stale.",
        },
        ExtractorDescriptor {
            id: "windows_bioskbd",
            description: "Read queued BIOS keyboard events from the physical BIOS Data Area.",
            state: ExtractorState::Implemented,
            limitations: "Reads the bounded legacy BIOS Data Area keyboard ring buffer from physical address 0x417, validating head/tail pointers and reporting ASCII/scan codes. It does not recover consumed Windows input and is generally unavailable on UEFI-only systems; image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_ob_header_cookie",
            description: "Read nt!ObHeaderCookie using an image-matched Windows kernel PDB.",
            state: ExtractorState::Implemented,
            limitations: "Requires an identity-matched AMD64 kernel PDB, validated kernel base, and readable System page tables. Reading the cookie does not validate object headers or type indices; other architectures and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_mbrscan",
            description: "Scan captured bytes for MBR signatures, boot code, and partition records.",
            state: ExtractorState::Implemented,
            limitations: "Applies Volatility's 0x55aa signature and nonzero boot-code candidate checks. Reports partition metadata and SHA-256 hashes but does not disassemble or dump boot code; physical offsets require a parsed image map, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_services",
            description: "Recover Windows service records from the Service Control Manager process.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 plus PDB-derived paths validated on Windows 10 build 19041 and Windows 11 24H2 build 26100; standalone CLI and MCP commands accept a PDB only after CodeView identity verification. XP selects PAE or non-PAE only after validating the KPCR self pointer. Scanning depends on services.exe and resident service-record pages. Registry service configuration is reported separately after resolving SYSTEM\\Select\\Current; unreadable hives or missing cells leave its separate status incomplete, and ServiceDll is optional under Parameters. XP flat VMware page-frame reads without snapshot metadata are disclosed as a hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_service_sids",
            description: "Derive NT SERVICE SIDs from service names under the active SYSTEM control set.",
            state: ExtractorState::Implemented,
            limitations: "Uses the validated service registry traversal supported on Windows 7 SP1 x64, XP SP3 x86, Windows 10 build 19041, and Windows 11 build 26100. It reports every recovered service name and does not apply Volatility's bundled known-service SID exclusion list; image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "windows_svc_diff",
            description: "Compare in-memory SCM records with active SYSTEM service configuration.",
            state: ExtractorState::Implemented,
            limitations: "Compares recovered services.exe records with active ControlSet service keys and available image path, display name, service type, and start type values. This covers Volatility 2 ServiceDiff's in-memory SCM versus registry comparison but also emits additional mismatch classes; supported layouts are Windows 7 SP1 x64, XP SP3 x86, Windows 10 build 19041, and Windows 11 build 26100. Path normalization does not expand environment variables or device paths, and differences are leads for review, not proof of hidden services.",
        },
        ExtractorDescriptor {
            id: "windows_memory_regions",
            description: "Enumerate virtual memory regions from Windows process VAD trees.",
            state: ExtractorState::Implemented,
            limitations: "Windows 6.1.7601 x64 and XP SP3 x86 fixed layouts plus supported AMD64 VAD layouts from a matching kernel PDB; XP PAE/non-PAE mode is selected through unique KPCR self-pointer validation. Mapped FILE_OBJECT.FileName values are optional when the backing-object chain is available, working-set residency is not included, and VAD ranges do not prove captured page contents.",
        },
        ExtractorDescriptor {
            id: "windows_vad_walk",
            description: "Walk Windows process VAD trees and return per-node tree pointers and address ranges.",
            state: ExtractorState::Implemented,
            limitations: "Returns VAD node offset, parent/left/right pointers, computed tree depth when the parent chain is complete, start/end, and pool tag using Windows 7/XP fixed layouts and supported AMD64 PDB layouts. Tree coverage remains subject to process/VAD read limits, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_statistics",
            description: "Count supported Windows virtual page-table mapping extents and covered 4 KiB pages from the System process page tables.",
            state: ExtractorState::Implemented,
            limitations: "Supports Windows 7 SP1 x64, PDB-derived AMD64, and XP SP2/SP3 x86 with KPCR-validated PAE mode. Nonpresent PTEs are not split into pagefile, transition, and other states. Mapping-extent counts match Volatility's unit; separate 4 KiB coverage counts are also provided. Traversal is capped at 500,000 page tables, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_virtmap",
            description: "Enumerate named Windows system virtual-address regions from a matching kernel PDB.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports AMD64 PDBs with _MI_VISIBLE_STATE.SystemVaRegions, embedded SystemVaType, or standalone MiSystemVaType and _MI_SYSTEM_VA_TYPE. x86-specific layouts and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_truecrypt_passphrase",
            description: "Recover cached TrueCrypt passphrases from loaded truecrypt.sys .data sections.",
            state: ExtractorState::Implemented,
            limitations: "Scans a loaded PE module's .data section for printable, length-validated Password structures with Volatility's three-zero-padding check; NUL termination is reported but not required. Supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 module mappings; unloaded modules and other products are not scanned, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_truecrypt_summary",
            description: "Correlate existing Windows process, module, service, symbolic-link, file, driver, and TrueCrypt passphrase extractors.",
            state: ExtractorState::Implemented,
            limitations: "Provides an indicator summary with source completeness. TrueCrypt device-extension and master-key recovery, SOFTWARE uninstall-version lookup, and image comparison are pending; source plugin layout and pool-scan limits carry through.",
        },
        ExtractorDescriptor {
            id: "windows_truecrypt_master",
            description: "Recover TrueCrypt 7.0a/7.1a master keys from supported AMD64 disk-device extensions.",
            state: ExtractorState::Implemented,
            limitations: "Supports matching PDB-backed Windows 10 build 19041 and Windows 11 build 26100 layouts. Uses the selected TrueCrypt version's fixed EXTENSION/CRYPTO_INFO offsets; x86, other versions/builds, unlinked drivers, and image comparison remain pending. Key bytes reflect capture-time device state.",
        },
        ExtractorDescriptor {
            id: "windows_verinfo",
            description: "Extract fixed PE version metadata and version strings from loaded Windows process modules and kernel drivers.",
            state: ExtractorState::Implemented,
            limitations: "Reads fixed file/product version fields and StringFileInfo values from RT_VERSION resources in loaded process and kernel PE images using x64 or XP x86 page tables. The optional Volatility extensive physical-layer OriginalFilename scan is not implemented; version resource trees are bounded and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_iat",
            description: "Enumerate main-executable import address table entries and current resolved targets for Windows processes.",
            state: ExtractorState::Implemented,
            limitations: "Parses process main-image import descriptors and reports IAT slot and current target. It does not parse imports from separately loaded DLLs or resolve expected targets against export tables; supports Windows 7/PDB AMD64 and XP SP2/SP3 x86, with image comparison pending.",
        },
        ExtractorDescriptor {
            id: "windows_api_hooks",
            description: "Compare main-image Windows IAT targets with recovered user-mode module ranges for hook triage.",
            state: ExtractorState::Implemented,
            limitations: "Checks main executable IAT entries only; DLL IATs, export-table, inline, Winsock, and kernel hooks are pending. Outside-library targets are review leads because forwarded exports may resolve in other modules. Module attribution relies on supported PEB loader lists; image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_direct_syscalls",
            description: "Detect direct x64 SYSCALL invocation blocks in supported Windows process VADs.",
            state: ExtractorState::Implemented,
            limitations: "Scans AMD64 Windows 7/PDB-derived process VADs smaller than 10,000,000 bytes with bounded per-process and total scan sizes, excluding ntdll.dll and win32u.dll. Requires writes to RAX and R10, a SYSCALL instruction, and return; supports neither WOW64 nor x86 and has not been image-compared. Findings are technique indicators, not proof of malicious intent.",
        },
        ExtractorDescriptor {
            id: "windows_indirect_syscalls",
            description: "Detect indirect system-call blocks that jump into a SYSCALL instruction in ntdll.dll or win32u.dll.",
            state: ExtractorState::Implemented,
            limitations: "Scans AMD64 Windows 7/PDB-derived process VADs smaller than 10,000,000 bytes with bounded per-process and total scan sizes. Requires writes to RAX and R10, a RIP-relative FF 25 jump, and a target resolving to SYSCALL in a mapped ntdll.dll or win32u.dll VAD. WOW64, x86, broader layouts, and image comparison are pending. Findings are technique indicators, not proof of malicious intent.",
        },
        ExtractorDescriptor {
            id: "windows_etwpatch",
            description: "Check selected process ETW export entry points for RET or near-JMP patches.",
            state: ExtractorState::Implemented,
            limitations: "Reads the first byte of selected ETW exports from loader-listed ntdll.dll and advapi32.dll modules on Windows 7/PDB-derived AMD64 and XP SP2/SP3 x86. Only RET and near JMP are reported; short jumps, other patch forms, manually mapped modules, and image comparison are pending. These signatures are suspicious indicators, not proof of malicious patching.",
        },
        ExtractorDescriptor {
            id: "windows_unhooked_syscalls",
            description: "Compare selected ntdll syscall-stub implementations across Windows processes.",
            state: ExtractorState::Implemented,
            limitations: "Compares 32 bytes for 45 named ntdll exports and groups x86/x64 variants separately. Differences may reflect legitimate module-version or process-specific changes and are not proof of hooking. PEB loader lists, Windows 7/PDB-derived AMD64 and XP SP2/SP3 x86 are supported; WOW64 nuances, manually mapped modules, broader layouts, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_pe_symbols",
            description: "Resolve named exports from selected DLLs loaded in Windows processes.",
            state: ExtractorState::Implemented,
            limitations: "The processes source resolves named PE exports and exact absolute-address matches in loader-listed process modules. The kernel source resolves base-kernel symbols through its identity-matched AMD64 PDB and loaded-module symbols through each module's CodeView-identity-matched PDB, with PE exports as a fallback. Modules without readable RSDS records or retrievable PDBs fall back to exports; imports, forwarded-export recursion, manually mapped images, XP kernel PDBs, broader layouts, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_skeleton_key_check",
            description: "Check active LSASS cryptdll RC4-HMAC structures for function pointers outside cryptdll.",
            state: ExtractorState::Implemented,
            limitations: "Implements bounded scanning of loader-listed cryptdll.dll VADs for RC4-HMAC KERB_ECRYPT candidates and flags Initialize/Decrypt pointers outside the mapping. Supports Windows 7/PDB-derived AMD64 VAD layouts. PDB expected-function validation, CDLocateCSystem disassembly fallback, XP/x86, broader builds, and image comparison are pending; findings are indicators, not confirmation of Skeleton Key malware.",
        },
        ExtractorDescriptor {
            id: "windows_pool_scan",
            description: "Find Windows pool-tag headers with plausible fixed or PDB-described allocation sizes.",
            state: ExtractorState::Implemented,
            limitations: "Scans mapped physical ranges for selected or Volatility-builtin pool tags and parses Windows 7 SP1 x64 or XP SP2/SP3 x86 fixed pool headers, or AMD64 _POOL_HEADER fields from an identity-matched PDB when all required fields are present. Virtual kernel-layer scanning, object-header type checks, pool-state classification, layouts without usable PDB fields, and image comparison are pending. Results are candidates, not validated objects.",
        },
        ExtractorDescriptor {
            id: "windows_multiscan",
            description: "Bundle the available Windows pool-backed object scanners into one result.",
            state: ExtractorState::Implemented,
            limitations: "Runs nine existing MAE scanners with individual status, diagnostics, and per-scanner result bounds. The full Volatility 2 MultiScan set, shared single-pass pool traversal, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_raw2dmp",
            description: "Convert PDB-profiled AMD64 Windows physical memory to a full DMP container.",
            state: ExtractorState::Implemented,
            limitations: "Preserves mapped physical runs and emits the DMP header from KDBG, identity-matched PDB globals, KUSER_SHARED_DATA, and recovered processor KPCRs. CPU CONTEXT/exception data are unavailable; x86, bitmap/small dump formats, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_objtypescan",
            description: "Validate Windows object-type pool allocations against the kernel object-type pointer.",
            state: ExtractorState::Implemented,
            limitations: "Partial ObjTypeScan support for Windows 7 SP1 x64 using the identity-matched kernel PDB and ObpTypeObjectType pointer. XP/modern Windows, pool-state classification, and comparison against Volatility remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_pool_peek",
            description: "Inspect bounded pool-tagged allocations with raw header previews.",
            state: ExtractorState::Implemented,
            limitations: "Supports Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed pool headers and a single four-byte tag. Size filters, low-bit paged/nonpaged filtering, and hexdumps are bounded; PDB-selected headers, virtual kernel-layer scanning, allocation/object validation, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_pool_tracker",
            description: "Read per-tag paged and nonpaged allocation counters from KDBG PoolTrackTable.",
            state: ExtractorState::Implemented,
            limitations: "Windows major version 6 AMD64 full crash dumps and Windows 7 SP1 x64 raw images only, with PID 4, validated KDBG, and identity-matched PDB layouts for KDDEBUGGER_DATA64 and POOL_TRACKER_TABLE. Other raw builds, x86, XP/2003, bitmap dumps, modern major versions, pooltag.txt name enrichment, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_impscan",
            description: "Disassemble executable main-image sections and locate indirect calls or jumps referencing parsed IAT slots.",
            state: ExtractorState::Implemented,
            limitations: "Uses iced-x86 to disassemble executable sections of each active process's main PE image and matches indirect CALL/JMP operands to named IAT entries. It does not scan loaded DLL code or kernel-mode ranges, support caller-selected base/size or physical EPROCESS offsets, resolve forwarded exports, or cover x86 layouts beyond XP SP2/SP3; unreadable code pages and image comparison remain limitations. A callsite is not proof of execution.",
        },
        ExtractorDescriptor {
            id: "windows_hashdump",
            description: "Decrypt local Windows SAM LM/NT password hashes using the SYSTEM boot key.",
            state: ExtractorState::Implemented,
            limitations: "Reconstructs the active SYSTEM boot key from registry key classes, then decrypts SAM hashed boot keys and user LM/NT verifiers for SAM/HBootKey revisions 2/3 and hash revisions 1/2. Domain credentials, cached logons, LSA secrets, unreadable hives, and image comparison are not covered.",
        },
        ExtractorDescriptor {
            id: "windows_hibinfo",
            description: "Inspect Windows hibernation PO_MEMORY_IMAGE metadata and the first Xpress marker.",
            state: ExtractorState::Implemented,
            limitations: "Parses header fields and checks the Xpress marker position; hibernation page decompression, physical memory mapping, processor-state registers, PEB/Windows version discovery, zeroed-header brute force, Windows 8+ formats, and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_evtlogs",
            description: "Recover legacy Windows XP EVT records from mapped event log files in services.exe.",
            state: ExtractorState::Implemented,
            limitations: "Supports XP SP2/SP3 x86 VADs and legacy EVT records only; Windows 2003, EVTX, logs not mapped in services.exe, message-resource rendering, SID-name enrichment, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "hpakinfo",
            description: "Inspect HPAK container section metadata and locate the PHYSDUMP section.",
            state: ExtractorState::Implemented,
            limitations: "Traverses at most 256 linked section records, checks payload bounds, and reports metadata; extraction supports only the PHYSDUMP section and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "hpakextract",
            description: "Extract HPAK PHYSDUMP data as a raw memory image.",
            state: ExtractorState::Implemented,
            limitations: "Supports raw and zlib-compressed PHYSDUMP sections up to 1 TiB. Other HPAK sections and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "vboxinfo",
            description: "Inspect VirtualBox ELF core descriptor metadata and physical memory runs.",
            state: ExtractorState::Implemented,
            limitations: "Validates supported little-endian ELF64 VBCORE descriptors and lists file-backed PT_LOAD ranges. CPU-state notes, guest profile discovery, other core versions, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "qemuinfo",
            description: "Inspect QEMU ELF core notes and physical memory runs.",
            state: ExtractorState::Implemented,
            limitations: "Validates the QEMU CORE note in little-endian ELF32/ELF64 cores and lists file-backed PT_LOAD ranges. Architecture-specific CPU-note details, guest profile discovery, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "vmwareinfo",
            description: "Inspect VMware snapshot metadata groups, tags, and physical memory runs.",
            state: ExtractorState::Implemented,
            limitations: "Parses VMSS/VMSN tags and supported page maps; CPU-state and screenshot contents are not decoded, VMEM requires a sidecar, direct snapshot metadata is used as backing only when its ranges validate, and image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "windows_sockscan",
            description: "Scan Windows XP pool allocations for TCPA socket address objects.",
            state: ExtractorState::Implemented,
            limitations: "Supports XP SP2/SP3 x86 and validates a strict subset of legacy TCPA records; Windows 2003, other XP profiles, raw FILETIME formatting, complete Volatility pool candidate parity, and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_lsadump",
            description: "Decrypt named LSA secrets from the Windows SECURITY hive.",
            state: ExtractorState::Implemented,
            limitations: "Reconstructs the SYSTEM boot key and decrypts SECURITY Policy\\Secrets\\*\\CurrVal entries using XP legacy DES/RC4 or Vista-or-later AES. Secret schemas, old values, domain/cached credentials, and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_cachedump",
            description: "Decrypt cached Windows domain logon verifier records from the SECURITY hive.",
            state: ExtractorState::Implemented,
            limitations: "Uses decrypted SECURITY NL$KM and current NL$ cache entries, supporting XP RC4/HMAC-MD5 and Vista-or-later AES. It returns cached hashes rather than plaintext passwords; cache coverage and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_memmap",
            description: "Map Windows process address spaces to physical addresses and captured image offsets.",
            state: ExtractorState::Implemented,
            limitations: "AMD64 walks four-level user addresses; XP x86 PAE/non-PAE traverses the full 32-bit address space. Optional packed per-process dumps are capped at 2 GiB per process by default and list missing ranges; image comparison remains pending.",
        },
        ExtractorDescriptor {
            id: "windows_strings",
            description: "Extract printable Windows image strings and attribute captured process and kernel pages to virtual addresses.",
            state: ExtractorState::Implemented,
            limitations: "Can scan captured image bytes or consume decimal offsets from a `strings -t d` output file. Reverse-maps selected physical addresses through supported process and kernel page tables; kernel aliases are not labeled by module, uncaptured strings remain unattributed, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_vad_regex_scan",
            description: "Search readable Windows process VADs with a byte regular expression.",
            state: ExtractorState::Implemented,
            limitations: "Supports Windows 7 SP1 x64, XP SP2/SP3 x86, and supported PDB-derived AMD64 VAD layouts. VADs larger than the configured per-region bound are skipped; readable runs in partially unreadable VADs are scanned separately and the result is marked incomplete. Scanning is capped at 1 GiB per image, matches do not cross unreadable gaps or VAD boundaries, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_vad_yara_scan",
            description: "Scan readable Windows process VADs with YARA-X rules.",
            state: ExtractorState::Implemented,
            limitations: "Supports Windows 7 SP1 x64, XP SP2/SP3 x86, and supported PDB-derived AMD64 VAD layouts. VADs are read and scanned in bounded chunks, including ranges larger than 64 MiB; readable page runs within partially unreadable VADs are scanned and reported incomplete. Scanning is capped at 1 GiB per image, matches do not cross unreadable gaps or VAD boundaries, and image comparison is pending.",
        },
        ExtractorDescriptor {
            id: "windows_ssdt",
            description: "Enumerate native AMD64 Windows system service entries through a matched kernel PDB.",
            state: ExtractorState::Implemented,
            limitations: "Requires a CodeView-identity-matched AMD64 kernel PDB and validated PID 4 page tables. Only the native KiServiceTable is read; x86, Win32k shadow tables, individual driver PDB symbol names, and image comparison are pending. PDB function lookup is targeted to service addresses and bounded to 5,000,000 global symbol records.",
        },
        ExtractorDescriptor {
            id: "windows_unloaded_modules",
            description: "Recover historical unloaded Windows kernel-module records from MmUnloadedDrivers.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports AMD64 images whose identity-matched kernel PDB describes _UNLOADED_DRIVER and _UNICODE_STRING. MmLastUnloadedDriver counts above 1,024 are clamped and disclosed as smeared, matching Volatility's bound. x86 and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_kpcrs",
            description: "Enumerate AMD64 KPCR/PRCB addresses and recover PDB-described per-CPU metadata through KiProcessorBlock.",
            state: ExtractorState::Implemented,
            limitations: "Requires a CodeView-identity-matched AMD64 kernel PDB describing KiProcessorBlock, KeNumberProcessors, _KPCR.Prcb, and _KPRCB, plus validated PID 4 page tables. Reports optional KPCR version/IDT/GDT pointers and PRCB processor/current/idle/next thread fields. Enumerates active processors only and does not scan for orphaned KPCRs. Processor count is capped at 256; x86 layouts and image comparison are pending.",
        },
        ExtractorDescriptor {
            id: "windows_timers",
            description: "Enumerate per-CPU Windows kernel timer-table entries and their DPC routines.",
            state: ExtractorState::Implemented,
            limitations: "Currently supports AMD64 timer tables described by a matching kernel PDB and requires validated KPCRs and PID 4 page tables. Timer-list walks are bounded and checked for reciprocal links; x86 layouts and image comparison are pending. Only timers linked from recovered per-CPU tables are found, and DPC routines outside loaded-module ranges remain unattributed.",
        },
        ExtractorDescriptor {
            id: "windows_symlinkscan",
            description: "Scan Windows kernel pools for symbolic-link object candidates and recover names and targets.",
            state: ExtractorState::Implemented,
            limitations: "Supports AMD64 matching-PDB layouts when pool, object-header, symbolic-link, object-type, and ObHeaderCookie fields are available and pass bounds checks. Candidates require a validated pool tag and ObjectType == SymbolicLink; stale/freed objects may remain. Image comparison across Windows builds is pending.",
        },
        ExtractorDescriptor {
            id: "windows_malfind",
            description: "Scan Windows process VADs for writable-executable or dirty executable-page candidates, with optional bounded dumps.",
            state: ExtractorState::Implemented,
            limitations: "Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus supported AMD64 VAD layouts from a matching kernel PDB; XP selects PAE or non-PAE only after validating the KPCR self pointer. Reports RWX and dirty executable-page evidence, Volatility-style sample notes, bounded x86/x64 disassembly, and optional per-candidate VAD dumps. Dirty-page and nonzero-content scans stop at 65,536 pages per VAD; dumps are capped at 1 GiB each and report missing pages. This protection heuristic identifies candidates, not malicious injection. Samples are bounded to 64 bytes; absent pages and very large regions remain incomplete. Image comparison remains pending; XP flat VMware offsets without snapshot metadata are a disclosed hypothesis.",
        },
        ExtractorDescriptor {
            id: "windows_netscan",
            description: "Volatility-compatible command name for Windows TCP/UDP pool scans.",
            state: ExtractorState::Implemented,
            limitations: "Aliases windows_network. Pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and Windows 11 build 26100; Windows 7 x64 was image-compared against Volatility 2 netscan. Volatility 3 layouts and broader image comparisons remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_netstat",
            description: "Volatility-compatible command name for Windows active network table checks.",
            state: ExtractorState::Implemented,
            limitations: "Aliases windows_network. XP SP3 x86 endpoint candidates are checked against active tcpip.sys tables; Windows 7 and Windows 11 currently use the pool-scanning path. Full Volatility 3 NetStat parity and image comparison remain pending.",
        },
        ExtractorDescriptor {
            id: "windows_connections",
            description: "List active Windows XP TCP connections confirmed by the tcpip.sys connection table.",
            state: ExtractorState::Implemented,
            limitations: "Windows XP SP3 x86 only. Returns TCPT pool records that are confirmed in the active TCP table; Windows 2003 and other XP profiles remain unsupported.",
        },
        ExtractorDescriptor {
            id: "windows_connscan",
            description: "Scan Windows XP memory for legacy TCP connection pool records.",
            state: ExtractorState::Implemented,
            limitations: "Windows XP SP3 x86 only. Returns structurally validated TCPT pool candidates and retains active-table membership as additional evidence; Windows 2003 and other XP profiles remain unsupported.",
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
