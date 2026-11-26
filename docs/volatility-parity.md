# Volatility plugin parity tracker

## Baseline

The primary compatibility baseline is **Volatility 3 Framework 2.28.2**, pinned to upstream commit `881e970121c16f0932fb9d16fbd5fb258cbcbf75`. The list below was collected from that release’s CLI plugin inventory and includes modules that Volatility itself could not load on the inventory host because of optional dependencies. Plugin names and implementations are defined by the [official Volatility 3 source](https://github.com/volatilityfoundation/volatility3/tree/v2.28.2/volatility3/framework/plugins).

This is a progress tracker, not a parity claim. **Partial** means MAE has related extraction but does not yet match the plugin’s full fields, checks, supported layouts, and result semantics. **Implemented, parity pending** means a MAE code path exists but has not yet been image-compared with the pinned plugin. Every row must reach image-backed parity evidence before it can count as covered.

The tracker covers the pinned Volatility 3 and Volatility 2 baselines below. Plugin inventories are separate: matching a Volatility 3 command does not establish Volatility 2 parity.

## Cross-platform and framework plugins (9)

| Volatility 3 plugin | MAE status | MAE path |
|---|---|---|
| `banners.Banners` | Partial (Linux and Darwin version-string scanning plus known Windows kernel CodeView PDB identities; exact build identification, malformed/stale-banner classification, and image comparison pending) | `banners; linux-banner; windows-symbols; inspect` |
| `configwriter.ConfigWriter` | Partial (writes stable image/layer configuration and optional full MAE extractor inventory; it does not serialize Volatility automagic context state) | `configwriter` |
| `frameworkinfo.FrameworkInfo` | Partial (reports MAE build target, version, and registered extractor inventory; it does not enumerate Volatility-style interface subclasses) | `framework-info` |
| `isfinfo.IsfInfo` | Partial (ISF metadata and top-level symbol/type counts; image compatibility and nested layout validation pending) | `isf-info` |
| `layerwriter.LayerWriter` | Partial (lists and exports MAE's primary raw or mapped physical layer, zero-filling unmapped gaps; virtual layers and image comparison pending) | `layerwriter` |
| `regexscan.RegExScan` | Partial (Rust regex syntax; no look-around/backreferences; no image comparison) | `regex-scan` |
| `timeliner.Timeliner` | Partial (chronologically combines Windows MFT, registry, thread, unloaded-module, network, and session timestamps; Linux Bash history/boot time, process creation, and Lsof inode access/change/modification events; macOS Bash history; remaining sources and image comparison pending) | `timeliner` |
| `vmscan.Vmscan` | Partial (validates page-start VMCS candidates for the five bundled Intel revisions with abort, link-pointer, CR4, and CR3 checks; image comparison pending) | `vmscan` |
| `yarascan` | Partial (YARA-X scan over mapped image chunks; process VMA layers and image comparison pending) | `yara-scan` |

## Windows plugins (103)

| Volatility 3 plugin | MAE status | MAE path |
|---|---|---|
| `windows.amcache.Amcache` | Partial (bounded Amcache hive traversal for File/Programs and InventoryApplication/InventoryApplicationFile/InventoryDriverBinary branches; not all fields/schemas or image comparison) | `windows-amcache` |
| `windows.bigpools.BigPools` | Partial (AMD64 PDB-backed `PoolBigPageTable`, with optional identity-matched PDB input; one-million-entry/64 MiB bounds, x86 layouts and image comparison pending) | `windows-big-pools` |
| `windows.callbacks.Callbacks` | Partial (PDB-backed image/thread/process notifications, bugcheck and registry callbacks, plus bounded IoFs/IoSh/Cbrb/DbCb/Pnp pool scans with optional identity-matched PDB input; pool rows may be stale/freed, x86 and image comparison pending) | `windows-callbacks` |
| `windows.cmdline.CmdLine` | Partial (Windows 7/XP fixed layouts and optional identity-matched AMD64 PDB-described process/PEB layouts; unmapped PEB data and image comparison pending) | `windows-command-lines` |
| `windows.crashinfo.Crashinfo` | Partial (full/bitmap dump header signature, versions, bugcheck, processor count, key kernel pointers, physical runs, formatted uptime/UTC time, comment, and bitmap summary; kernel/small dumps and image comparison pending) | `inspect` |
| `windows.deskscan.DeskScan` | Partial (Windows 7 SP1 x64 `Desk` pool candidates placed using identity-matched win32k `tagDESKTOP`; PID 4 reverse mapping and object-header/parent-station validation; other sessions and full PtiList owner traversal pending) | `windows-deskscan` |
| `windows.desktops.Desktops` | Partial (Windows 7 SP1 x64 station desktop-list traversal, reciprocal PtiList walk, and recovered EPROCESS owner attribution; other sessions, unknown owners, and image comparison pending) | `windows-desktops` |
| `windows.devicetree.DeviceTree` | Partial (AMD64 matching-PDB Driver/DEVICE_OBJECT layouts with validated device/attachment chains; stale pool objects may remain, image comparison across builds pending) | `windows-device-tree` |
| `windows.dlllist.DllList` | Partial (Windows 7/XP fixed layouts and optional identity-matched AMD64 PDB-described process/PEB loader layouts; file-backed VAD comparison and image comparison pending) | `windows-modules` |
| `windows.driverirp.DriverIrp` | Partial (28 dispatch slots from validated Driver object pool candidates; module attribution and kernel PDB names when available; stale candidates and image comparison remain) | `windows-driver-irp` |
| `windows.drivermodule.DriverModule` | Partial (Windows 7/XP fixed paths and optional identity-matched AMD64 PDB-derived module list; unlinked/unloaded modules and image comparison pending) | `windows-kernel-modules` |
| `windows.driverscan.DriverScan` | Partial (Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus AMD64 matching-PDB pool/object/driver layouts; pool candidates may be stale or freed, image comparison across PDB-backed builds pending) | `windows-driver-objects` |
| `windows.dumpfiles.DumpFiles` | Partial (committed named file-backed process VAD pages plus PDB-described resident DataSectionObject/ImageSectionObject pages and InitialVacbs, flat-array, and bounded sparse-tree SharedCacheMap VACBs; fixed/x86 layouts and unmapped content pending) | `windows-dumpfiles; windows-files; extract-file` |
| `windows.envars.Envars` | Partial (Windows 7/XP fixed layouts and optional identity-matched AMD64 PDB-described process/PEB layouts; bounded environment blocks, missing pages and image comparison pending) | `windows-envars` |
| `windows.filescan.FileScan` | Partial (Windows 7/XP fixed layouts and optional identity-matched AMD64 PDB-described FILE_OBJECT/pool layouts; stale/freed candidates and image comparison pending) | `windows-files` |
| `windows.getservicesids.GetServiceSIDs` | Partial (derives S-1-5-80 service SIDs from recovered active SYSTEM service keys; does not filter Volatility's bundled known-service names, image comparison pending) | `windows-service-sids` |
| `windows.getsids.GetSIDs` | Partial (Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed token layouts plus PDB-described AMD64 layouts; XP validates paging mode; image comparison and remaining builds pending) | `windows-sids` |
| `windows.handles.Handles` | Partial (Windows 7/XP fixed layouts and optional identity-matched AMD64 PDB-described handle/object layouts; inline-array bounds, unresolved objects, and image comparison pending) | `windows-handles` |
| `windows.hollowprocesses.HollowProcesses` | Partial (PEB image base versus EPROCESS section base, executable VAD protection, and loader-listed module VAD protection; supported AMD64 layouts only, image comparison pending) | `windows-hollow-processes` |
| `windows.info.Info` | Partial (AMD64 PDB-backed kernel base, DTB, KDBG/KPCR addresses, NTBuildLab/CSDVersion, KUSER system time/version/product/system-root fields, processor count, and kernel PE metadata; layer dependency names, x86, and image comparison pending) | `windows-info; inspect; windows-symbols` |
| `windows.joblinks.JobLinks` | Partial (matching AMD64 PDB `_EPROCESS.Job` and `_EJOB.ProcessListHead` traversal with reciprocal-link, ownership, cycle, and count checks; optional identity-matched PDB input, process session IDs, image paths, x86/fixed layouts, and image comparison pending) | `windows-joblinks` |
| `windows.kpcrs.KPCRs` | Partial (AMD64 KPCR/PRCB enumeration via `KiProcessorBlock` and matching PDB; x86 and image comparison pending) | `windows-kpcrs; analyze` |
| `windows.ldrmodules.LdrModules` | Partial (file-backed VADs with validated PE headers compared against three PEB loader lists; supported Windows 7/XP and PDB-derived AMD64 layouts only, private VADs and image comparison pending) | `windows-modules` |
| `windows.malfind.Malfind` | Partial (Windows 7/XP and PDB-derived AMD64 VAD candidates, RWX and dirty executable-page evidence, bounded VAD content checks, 64-byte samples, Volatility-style notes, x86/x64 disassembly, and optional per-candidate dumps; unlimited empty checks and image comparison pending) | `windows-malfind` |
| `windows.malware.drivermodule.DriverModule` | Partial | `windows-kernel-modules` |
| `windows.malware.hollowprocesses.HollowProcesses` | Partial (same implementation as deprecated alias; supported AMD64 layouts only, image comparison pending) | `windows-hollow-processes` |
| `windows.malware.ldrmodules.LdrModules` | Partial (file-backed VADs with validated PE headers compared against three PEB loader lists; supported Windows 7/XP and PDB-derived AMD64 layouts only, private VADs and image comparison pending) | `windows-modules` |
| `windows.malware.malfind.Malfind` | Partial (Windows 7/XP and PDB-derived AMD64 VAD candidates, RWX and dirty executable-page evidence, bounded VAD content checks, 64-byte samples, Volatility-style notes, x86/x64 disassembly, and optional per-candidate dumps; unlimited empty checks and image comparison pending) | `windows-malfind` |
| `windows.malware.pebmasquerade.PebMasquerade` | Partial (EPROCESS short name, SeAudit image path when PDB types resolve, PEB image path/command line, and spoofed UNICODE_STRING length checks; image comparison pending) | `windows-peb-masquerade` |
| `windows.malware.processghosting.ProcessGhosting` | Partial (AMD64 PDB-backed EPROCESS.ImageFilePointer and file-backed VAD control-area DeletePending/DeleteOnClose checks; unreadable mappings, other layouts, and image comparison pending) | `windows-processghosting` |
| `windows.malware.svcdiff.SvcDiff` | Partial (in-memory SCM versus active SYSTEM service registry; differs from Volatility's pool-scan versus active-list comparison) | `windows-svc-diff` |
| `windows.mbrscan.MBRScan` | Partial (signature/boot-code validation, partition fields and hashes; no disassembly or boot-code dump, image comparison pending) | `windows-mbr-scan` |
| `windows.memmap.Memmap` | Partial (AMD64 four-level and XP x86 PAE/non-PAE page-table mappings across process address spaces, including transition PTEs and large pages; optional bounded packed process dumps with virtual-to-file offsets, missing ranges, and SHA-256; exact output semantics and image comparison pending) | `windows-memmap` |
| `windows.modscan.ModScan` | Partial | `windows-kernel-modules` |
| `windows.modules.Modules` | Partial (Windows 7/XP fixed paths and optional identity-matched AMD64 PDB-derived module list; unlinked/unloaded modules and image comparison pending) | `windows-kernel-modules` |
| `windows.mutantscan.MutantScan` | Partial (Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus AMD64 matching-PDB pool/object/mutant/name-info fields; stale pool objects may remain, image comparison across PDB-backed builds pending) | `windows-mutants` |
| `windows.pedump.PEDump` | Partial (caller-supplied user base reconstructed in selected AMD64 process address spaces, with section-header adjustment, fixed ImageBase, and missing-page manifests; module discovery, x86/kernel mode, and image comparison pending) | `windows-pedump` |
| `windows.poolscanner.PoolScanner` | Partial (scans Volatility builtin or caller-selected tags and parses fixed Windows 7/XP headers or AMD64 `_POOL_HEADER` fields from a matching PDB; object-type validation, pool-state classification, layouts without usable PDB fields, and image comparison pending) | `windows-pool-scan` |
| `windows.privileges.Privs` | Partial (Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-described AMD64 token layouts; XP validates paging mode and decodes variable LUID/attributes records; image comparison, XP SP2, and remaining builds pending) | `windows-privileges` |
| `windows.processghosting.ProcessGhosting` | Partial (deprecated alias; same direct EPROCESS and VAD control-area checks, with unreadable mappings, other layouts, and image comparison pending) | `windows-processghosting` |
| `windows.pslist.PsList` | Partial (dedicated active-list view with virtual/physical offset selection, PID filtering, PPID, image name, FILETIME creation/exit times, fixed-layout or PDB-derived thread count, fixed Windows 7/PDB-derived WoW64 state, session IDs when session memory is readable, and cached handle counts when `_HANDLE_TABLE.HandleCount` is readable; unsupported layouts and image comparison pending) | `windows-pslist; mae_windows_pslist` |
| `windows.psscan.PsScan` | Partial (dedicated `Pro\xe3`/`Proc` EPROCESS pool-tag scan intersected with structurally validated process candidates; PID filter, physical-offset mode, optional identity-matched AMD64 PDB pool headers, thread and cached handle counts, session ID, WoW64 state, active-list membership, process times, and disabled file-output status when available; layouts without usable PDB fields, process dumping, and image comparison pending) | `windows-psscan; mae_windows_psscan` |
| `windows.pstree.PsTree` | Partial (active-process tree with PID/PPID, image name, virtual/physical offset, thread and cached handle counts, session ID, WoW64 state, creation/exit times, EPROCESS audit path, PEB command line, and PEB image path when readable; PID filtering retains selected processes and their ancestors/descendants; image comparison pending) | `windows-pstree; mae_windows_pstree` |
| `windows.registry.amcache.Amcache` | Partial (same bounded Amcache hive extraction; field/schema parity and image comparison pending) | `windows-amcache` |
| `windows.registry.certificates.Certificates` | Partial (SYSTEM/SOFTWARE certificate-store records, friendly names, SHA-256, optional `.crt` export; user stores, issuer/validity/chain fields, and image comparison pending) | `windows-certificates` |
| `windows.registry.getcellroutine.GetCellRoutine` | Partial (PDB-derived hive handler pointers checked against loaded kernel-module address ranges; exact function-symbol attribution, XP, and image comparison pending) | `windows-getcellroutine` |
| `windows.registry.hivelist.HiveList` | Partial (active HiveList members only after reciprocal list validation; incomplete walks remain explicit; image comparison pending) | `windows-hivelist; mae_windows_hivelist` |
| `windows.registry.hivescan.HiveScan` | Partial (pool/big-pool CMHIVE candidates only, with optional active-list cross-check; stale/free candidates remain possible; image comparison pending) | `windows-hivescan; mae_windows_hivescan` |
| `windows.registry.printkey.PrintKey` | Partial | `windows-registry` |
| `windows.registry.scheduled_tasks.ScheduledTasks` | Partial (bounded TaskCache traversal, all four action types, common trigger fields, and DynamicInfo timestamps; some trigger variants, task XML cross-checks, full schema parity, and image comparison pending) | `windows-scheduled-tasks` |
| `windows.registry.userassist.UserAssist` | Partial | `windows-user-assist` |
| `windows.scheduled_tasks.ScheduledTasks` | Partial (deprecated alias; same bounded TaskCache extraction and partial decoder, with full schema parity and image comparison pending) | `windows-scheduled-tasks` |
| `windows.sessions.Sessions` | Partial (per-process session IDs through matching PDB layouts or pinned Windows 7 SP1 x64 session offsets, environment-derived user/session name, and creation time; fixed XP session-space reads, GUI session-space enumeration, and image comparison pending) | `windows-sessions` |
| `windows.shimcachemem.ShimcacheMem` | Partial (dedicated memory AVL traversal for Windows 11 24H2 build 26100 AMD64 with a matching kernel PDB; modified times can be unavailable, broader layouts and image comparison pending) | `windows-shimcachemem; mae_windows_shimcachemem` |
| `windows.ssdt.SSDT` | Partial (native AMD64 KiServiceTable via matching PDB; no x86 or Win32k shadow table, driver PDB names, or image comparison) | `windows-ssdt` |
| `windows.statistics.Statistics` | Partial (Windows 7/PDB AMD64 and XP x86 with validated PAE-mode selection; counts mapping extents using Volatility's unit and separately reports covered 4 KiB pages; nonpresent entries are not split into pagefile/transition classes and image comparison pending) | `windows-statistics` |
| `windows.strings.Strings` | Partial (extracts image strings or accepts decimal offsets from `strings -t d`, then reverse-maps captured physical pages through process and kernel page tables; module labels and image comparison pending) | `windows-strings; strings` |
| `windows.svcdiff.SvcDiff` | Partial (in-memory SCM versus active SYSTEM service registry; differs from Volatility's pool-scan versus active-list comparison) | `windows-svc-diff` |
| `windows.svclist.SvcList` | Partial | `windows-services` |
| `windows.svcscan.SvcScan` | Partial (Windows 7/XP fixed layouts and optional identity-matched AMD64 PDB-derived service process layouts; SCM field parity and image comparison pending) | `windows-services` |
| `windows.symlinkscan.SymlinkScan` | Partial (AMD64 matching-PDB pool/object/symbolic-link layouts with ObjectType validation; stale/freed candidates may remain, image comparison across builds pending) | `windows_symlinkscan` |
| `windows.timers.Timers` | Partial (AMD64 per-CPU timer tables via matching PDB, validated KPCRs, and PID 4 page tables; x86 layouts and image comparison pending) | `windows-timers` |
| `windows.truecrypt.Passphrase` | Partial (scans loaded AMD64/x86 `truecrypt.sys` `.data` section for printable cached Password structures with Volatility's three-zero-padding check; reports NUL termination and image comparison pending) | `windows-truecrypt-passphrase` |
| `windows.unloadedmodules.UnloadedModules` | Partial (AMD64 MmUnloadedDrivers array via matching PDB; x86 layouts and image comparison pending) | `windows-unloaded-modules` |
| `windows.vadinfo.VadInfo` | Partial (VAD metadata now includes parent pointers and PID/address filtering; bounded per-VAD export is available, while full field parity and image comparison remain pending) | `windows-memory-regions; windows-vad-dump` |
| `windows.vadregexscan.VadRegExScan` | Partial (byte-regex scanning of fully readable supported VADs; per-region and 1 GiB image bounds, no cross-VAD matches or image comparison) | `windows-vad-regex-scan` |
| `windows.vadwalk.VadWalk` | Partial | `windows-memory-regions` |
| `windows.virtmap.VirtMap` | Partial (AMD64 matching-PDB `_MI_VISIBLE_STATE.SystemVaRegions`, embedded `SystemVaType`, or standalone `MiSystemVaType` with `_MI_SYSTEM_VA_TYPE` labels; x86 layouts and image comparison pending) | `windows-virtmap` |
| `windows.windows.Windows` | Partial (Windows 7 SP1 x64 station/desktop traversal and bounded `spwndNext`/`spwndChild` tree walk; validates desktop links, titles, procedures, and recovered EPROCESS owners; other sessions and image comparison pending) | `windows-windows` |
| `windows.windowstations.WindowStations` | Partial (Windows 7 SP1 x64 `Wind` pool candidates placed using identity-matched win32k `tagWINDOWSTATION`; PID 4 reverse mapping and object-header names/session IDs; other sessions and image comparison pending) | `windows-windowstations` |
| `windows.cachedump` | Partial (current NL$ cache records decrypted with NL$KM using XP RC4/HMAC-MD5 or Vista+ AES; cache coverage and image comparison pending) | `windows-cachedump` |
| `windows.cmdscan` | Partial (Windows 7/XP resident console command-history structures; broader builds, history-size registry search, and image comparison pending) | `windows-cmdscan` |
| `windows.consoles` | Partial (Windows 7/XP console history, attached process, title, and resident screen-buffer recovery; broader builds, executable alias lists, and image comparison pending) | `windows-consoles` |
| `windows.debugregisters` | Partial (matching AMD64 PDB trap-frame offsets; reports DR0-DR3 mapped to file-backed VADs; module/symbol attribution and image comparison pending) | `windows-debugregisters` |
| `windows.direct_system_calls` | Partial (bounded AMD64 VAD scan for RAX/R10 setup, SYSCALL, and return blocks, excluding ntdll/win32u; WOW64, x86, broader VAD coverage, and image comparison pending) | `direct-system-calls; windows-direct-system-calls` |
| `windows.etwpatch` | Partial (first-byte RET/JMP checks for selected ETW exports in loader-listed ntdll/advapi32 modules; short jumps, other patch forms, unlinked modules, broader layouts, and image comparison pending) | `etwpatch; windows-etwpatch` |
| `windows.hashdump` | Partial (local SAM LM/NT hashes from SYSTEM boot key; revisions 2/3 and user hash revisions 1/2 supported; hive coverage and image comparison pending) | `windows-hashdump` |
| `windows.iat` | Partial (main-executable imports from process PEB, including IAT slot and current target; separate DLL imports, forwarded-export resolution, broader layouts, and image comparison pending) | `windows-iat` |
| `windows.indirect_system_calls` | Partial (bounded AMD64 VAD scan for RAX/R10 setup and RIP-relative indirect jumps targeting SYSCALL in ntdll/win32u; WOW64, x86, broader VAD coverage, and image comparison pending) | `indirect-system-calls; windows-indirect-system-calls` |
| `windows.lsadump` | Partial (named CurrVal secrets from SECURITY with legacy XP DES/RC4 or Vista+ AES; secret schemas, old values, hive coverage, and image comparison pending) | `windows-lsadump` |
| `windows.malware.direct_system_calls` | Partial (bounded AMD64 VAD scan for direct syscall invocation blocks; WOW64, x86, broader VAD coverage, and image comparison pending) | `direct-system-calls; mae_windows_malware_direct_system_calls` |
| `windows.malware.indirect_system_calls` | Partial (bounded AMD64 VAD scan for indirect syscall invocation blocks targeting ntdll/win32u; WOW64, x86, broader VAD coverage, and image comparison pending) | `indirect-system-calls; mae_windows_malware_indirect_system_calls` |
| `windows.malware.psxview` | Partial (physical EPROCESS candidate scan, validated active list, PDB-backed PspCidTable checks, recovered CSRSS process-handle view, and fixed-layout pool ETHREAD owner PIDs; not pool-tag PsScan, PspCidTable/CSRSS do not independently recover objects, session/desktop views and image comparison pending) | `windows-psxview` |
| `windows.malware.skeleton_key_check` | Partial (scans active LSASS cryptdll VADs for RC4-HMAC structures and flags Initialize/Decrypt pointers outside the mapping; PDB expected-function checks, disassembly fallback, x86, broader layouts, and image comparison pending) | `windows-skeleton-key-check` |
| `windows.malware.suspicious_threads` | Partial (active AMD64 PDB thread-start/VAD checks for file backing and PAGE_EXECUTE_WRITECOPY; executable-path mismatch and image comparison pending) | `windows-suspicious-threads` |
| `windows.malware.unhooked_system_calls` | Partial (cross-process byte comparison of 45 selected ntdll syscall exports; x86/x64 separated, WOW64 nuances, manually mapped modules, broader layouts, and image comparison pending) | `unhooked-system-calls; mae_windows_malware_unhooked_system_calls` |
| `windows.mftscan` | Partial (bounded FILE/BAAD carving, resident STANDARD_INFORMATION/FILE_NAME parsing, resident $DATA previews or opt-in full values capped at 16 MiB, and nonresident stream sizes; timelines, nonresident data runs, and image comparison pending) | `windows-mftscan` |
| `windows.netscan.NetScan` | Partial (pool-tagged TCP/UDP endpoints on Windows 7 SP1 x64, XP SP3 x86, and Windows 11 24H2; Windows 7 x64 matches the supplied Volatility 2 capture, broader Volatility 3 structure/layout parity pending) | `windows-netscan; windows-network` |
| `windows.netstat.NetStat` | Partial (XP SP3 x86 TCP/address-table cross-checks; other supported layouts currently use pool scanning; active tcpip.sys port-table traversal and Volatility 3 image comparison pending) | `windows-netstat; windows-network` |
| `windows.orphan_kernel_threads` | Partial (Windows 7/XP pool candidates owned by PID 4 or active child processes; start addresses outside loaded module ranges; PDB pool scanning, state checks, and image comparison pending) | `windows-orphan-kernel-threads` |
| `windows.pe_symbols` | Partial (resolves requested named exports from loader-listed process DLLs and reports VA/RVA; kernel PDB lookup, reverse lookup, imports, forwarded exports, manually mapped DLLs, broader layouts, and image comparison pending) | `windows-pe-symbols` |
| `windows.psxview.PsXView` | Partial (physical EPROCESS candidate scan, active process list, PDB-backed PspCidTable checks, recovered CSRSS process-handle view, and fixed-layout pool ETHREAD owner PIDs; remaining views and image comparison pending) | `windows-psxview` |
| `windows.registry.cachedump` | Partial (same current NL$ cache decryption as the legacy alias; cache coverage and image comparison pending) | `windows-cachedump` |
| `windows.registry.hashdump` | Partial (same local SAM hash decryption as the legacy alias; hive coverage and image comparison pending) | `windows-hashdump` |
| `windows.registry.lsadump` | Partial (same named LSA CurrVal secret extraction as the legacy alias; secret schema and image comparison pending) | `windows-lsadump` |
| `windows.skeleton_key_check` | Partial (same bounded AMD64 cryptdll RC4-HMAC pointer heuristic as malware namespace; PDB expected-function checks, disassembly fallback, x86, broader layouts, and image comparison pending) | `windows-skeleton-key-check` |
| `windows.suspended_threads` | Partial (matching AMD64 PDB `_ETHREAD.Tcb.SuspendCount`/`_KTHREAD.State` filtering; module and symbol attribution, false-positive filtering, other layouts, and image comparison pending) | `windows-suspended-threads` |
| `windows.suspicious_threads` | Partial (deprecated alias; same partial active-thread/VAD checks, with executable-path mismatch and image comparison pending) | `windows-suspicious-threads` |
| `windows.thrdscan` | Partial (Windows 7 SP1 x64 and XP SP3 x86 pool-tag scans plus optional identity-matched AMD64 PDB-derived ETHREAD lists; broader builds and image comparison are pending) | `windows-threads` |
| `windows.threads` | Partial (PDB-derived AMD64 process thread-list traversal plus Windows 7 SP1 x64 and XP SP3 x86 pool scans; explicit PDB input and image comparison pending) | `windows-threads` |
| `windows.unhooked_system_calls` | Partial (cross-process 32-byte comparison of selected ntdll syscall stubs, returning every implementation group; version differences and image comparison require review) | `unhooked-system-calls; windows-unhooked-system-calls` |
| `windows.vadyarascan` | Partial (on Windows 11 24H2 PID 400, both `$mz` hit addresses, CreateTime display, unavailable SessionId, and two-thread count match Volatility 3; the release scan took 0.22 seconds with the image and verified kernel PDB cached, versus 25.12 seconds through the full-image PDB scan; Volatility's earlier ~50-second first run included symbol setup and is not a comparable warm-cache benchmark; oversized VADs and broader layouts remain pending) | `windows-vad-yara-scan` |
| `windows.verinfo` | Partial (product versions from loaded PE RT_VERSION resources in process modules and kernel drivers; extensive physical OriginalFilename fallback and image comparison pending) | `windows-verinfo` |

## Linux plugins (60)

| Volatility 3 plugin | MAE status | MAE path |
|---|---|---|
| `linux.bash.Bash` | Partial | `linux-bash-history` |
| `linux.boottime.Boottime` | Partial (x86 and x86_64 ISFs; namespace rows when exact task/time_namespace layouts are present; no image comparison) | `linux-boottime` |
| `linux.capabilities.Capabilities` | Partial (dedicated per-task view with TID/TGID/PPID/EUID and five capability sets; unavailable sets remain null, credential namespace translation and image comparison pending) | `linux-capabilities` |
| `linux.check_afinfo.Check_afinfo` | Partial (modern x86 and x86_64 seq_operations globals; exact or function-range module kallsyms when the profile describes `Elf32_Sym`/`Elf64_Sym`; older afinfo layouts and image comparison pending) | `linux-check-afinfo` |
| `linux.check_creds.Check_creds` | Partial (active-task shared credential pointers; no image comparison) | `linux-check-creds` |
| `linux.check_idt.Check_idt` | Partial (x86 and x86_64 IDT gates, exact core symbols, and unique validated module-range attribution; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; image comparison pending) | `linux-check-idt` |
| `linux.check_modules.Check_modules` | Partial (x86 and x86_64 module_kset walk with Volatility's kobject reference-count threshold, compared by name with a complete active module list; image comparison pending) | `linux-check-modules` |
| `linux.check_syscall.Check_syscall` | Partial (x86 and x86_64 syscall handlers checked against exact core symbols and visible/unlisted module ranges; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names, with syscall names from captured resident unistd headers or handler-symbol prefixes; image comparison pending) | `linux-check-syscall; mae_linux_check_syscall` |
| `linux.ebpf.EBPF` | Partial (x86 and x86_64 prog_idr XArray and profile-described program names, tags, and types; legacy radix-tree IDR layouts and image comparison pending) | `linux-ebpf` |
| `linux.elfs.Elfs` | Partial (per-process VMA start ELF ident; no program-header validation, dump, or image comparison) | `linux-elfs` |
| `linux.envars.Envars` | Partial (dedicated `linux-envars` CLI and `mae_linux_envars` return PID, PPID, COMM, KEY, VALUE rows; applies Volatility's 8192-byte environment limit and stops at malformed entries; image comparison pending) | `linux-envars; mae_linux_envars` |
| `linux.graphics.fbdev.Fbdev` | Partial (profile-based metadata and optional raw dump; no PNG conversion or image comparison) | `linux-fbdev` |
| `linux.hidden_modules.Hidden_modules` | Partial (validated candidates absent from the active list; Volatility module-allocation bounds/alignment and image comparison are pending) | `linux-hidden-modules` |
| `linux.iomem.IOMem` | Partial (x86_64 plus x86 32-bit PAE/non-PAE page walks with a validated `init_task` anchor; exact profile and resource-field coverage plus image comparison pending) | `linux-iomem` |
| `linux.ip.Addr` | Partial (x86 and x86_64 ISF paths; no image comparison yet) | `linux-network-interfaces` |
| `linux.ip.Link` | Partial (x86 and x86_64 ISF paths; no image comparison yet) | `linux-network-interfaces` |
| `linux.kallsyms.Kallsyms` | Partial (x86 and x86_64 core symbols; profile-described loaded-module ELF32/ELF64 names, addresses, sizes, and types; Volatility-compatible descriptions for recognized symbol types; export flags when matching `kernel_symbol` tables are readable; ftrace module-map/trampoline symbols and modern `bpf_ksym` plus legacy `bpf_prog_aux` entries; supports Volatility-style source selection and per-source result limits; image comparison pending) | `linux-kallsyms` |
| `linux.keyboard_notifiers.Keyboard_notifiers` | Partial (x86 and x86_64 atomic notifier chain walks, exact core symbols, and module core-range attribution; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; image comparison pending) | `linux-keyboard-notifiers` |
| `linux.kmsg.Kmsg` | Partial | `linux-dmesg` |
| `linux.kthreads.Kthreads` | Partial (x86 and x86_64 exact-release ISF or DWARF layouts; exact core matches and validated module-range attribution on both; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; symbol scans capped at 4,096 entries and image comparison pending) | `linux-kthreads` |
| `linux.library_list.LibraryList` | Partial (ELF dynamic-table/link_map traversal; no image comparison) | `linux-library-list` |
| `linux.lsmod.Lsmod` | Partial | `linux-modules` |
| `linux.lsof.Lsof` | Partial (dedicated `linux-lsof`/MCP view reports process/thread-open paths, device, inode/type, permission mode, size, raw access/change/modification times, and Volatility-style UTC text at microsecond precision with a regular-files-only filter; complete thread-list coverage and image comparison pending) | `linux-lsof; mae_linux_lsof` |
| `linux.malfind.Malfind` | Partial (RWX, anonymous RX, and first executable dirty page; 64-byte previews with bounded x86/x64 disassembly; optional bounded VMA/page dumps; image comparison pending) | `linux-malfind` |
| `linux.malware.check_afinfo.Check_afinfo` | Partial (modern x86 and x86_64 seq_operations globals; exact or function-range module kallsyms when the profile describes `Elf32_Sym`/`Elf64_Sym`; older afinfo layouts and image comparison pending) | `linux-check-afinfo` |
| `linux.malware.check_creds.Check_creds` | Partial (active-task shared credential pointers; no image comparison) | `linux-check-creds` |
| `linux.malware.check_idt.Check_idt` | Partial (x86 and x86_64 IDT handler decoding, exact core-symbol matches, and unique validated module-range attribution; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; image comparison pending) | `linux-check-idt` |
| `linux.malware.check_modules.Check_modules` | Partial (x86 and x86_64 module_kset walk with Volatility's kobject reference-count threshold, compared by name with a complete active module list; image comparison pending) | `linux-check-modules` |
| `linux.malware.check_syscall.Check_syscall` | Partial (x86 and x86_64 syscall handlers checked against exact core symbols and visible/unlisted module ranges; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names, with syscall names from captured resident unistd headers or handler-symbol prefixes; image comparison pending) | `linux-check-syscall; mae_linux_check_syscall` |
| `linux.malware.hidden_modules.Hidden_modules` | Partial (validated candidates absent from the active list; Volatility module-allocation bounds/alignment and image comparison are pending) | `linux-hidden-modules` |
| `linux.malware.keyboard_notifiers.Keyboard_notifiers` | Partial (x86 and x86_64 atomic notifier chain walks, exact core symbols, and module core-range attribution; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; image comparison pending) | `linux-keyboard-notifiers` |
| `linux.malware.malfind.Malfind` | Partial (RWX, anonymous RX, and first executable dirty page; 64-byte previews with bounded x86/x64 disassembly; optional bounded VMA/page dumps; image comparison pending) | `linux-malfind` |
| `linux.malware.modxview.Modxview` | Partial | `linux-modules` (active-list cross-check; not kallsyms cross-view) |
| `linux.malware.netfilter.Netfilter` | Partial (modern x86 and x86_64 IPv4/IPv6 per-network-namespace hook arrays; older layouts, ARP, bridge, DECnet, NETDEV hooks, and image comparison are pending) | `linux-netfilter` |
| `linux.malware.process_spoofing.ProcessSpoofing` | Partial (exact-profile executable path, argv[0], and comm comparisons for active leaders; mount namespace path semantics and image comparison pending) | `linux-process-spoofing` |
| `linux.malware.tty_check.Tty_Check` | Partial (x86 and x86_64 configured TTY/line-discipline walks report `receive_buf`, exact core symbols, and validated module ranges; profile-described `Elf32_Sym`/`Elf64_Sym` layouts enable exact or function-range module symbol names, capped at 4,096 symbols per module; image comparison pending) | `linux-check-tty` |
| `linux.module_extract.ModuleExtract` | Partial (raw core-allocation export; ELF and symbol reconstruction pending) | `linux-module-extract` |
| `linux.modxview.Modxview` | Partial | `linux-modules` (active-list cross-check; not kallsyms cross-view) |
| `linux.mountinfo.MountInfo` | Partial (legacy SLAB objects plus validated active `mnt_namespace.list` chains or `mounts` RB-tree traversal; profile-described mount/parent IDs, namespace pointer/inode IDs and active process owners, device major/minor and source, filesystem type, mount/superblock options, shared/master/unbindable fields, read-only state, and reconstructed paths; global SLUB cache scan, propagate_from resolution, namespaces without active process owners, and image comparison pending) | `linux-mount; linux-mount-cache; linux-find-files` |
| `linux.netfilter.Netfilter` | Partial (modern x86 and x86_64 IPv4/IPv6 per-network-namespace hook arrays; older layouts, ARP, bridge, DECnet, NETDEV hooks, and image comparison are pending) | `linux-netfilter` |
| `linux.pagecache.Files` | Partial | `linux-page-cache; linux-export-cached-file` |
| `linux.pagecache.InodePages` | Partial | `linux-page-cache` |
| `linux.pagecache.RecoverFs` | Partial (mounted regular files only; symlinks, metadata, and image comparison pending) | `linux-recover-fs` |
| `linux.pidhashtable.PIDHashTable` | Partial (profile-selected XArray init PID namespace IDR or legacy `pid_hash`/`pidhash_shift` buckets with `pid.numbers` and `upid.pid_chain`; radix-tree IDR, nested namespaces, and image comparison pending) | `linux-pid-hash-table` |
| `linux.proc.Maps` | Partial (dedicated `linux-maps` CLI and `mae_linux_maps` return per-VMA PID/process/start/end/flags/page-offset/path/inode/device rows with PID and address filters; VMA dump is available through separate dump commands and image comparison remains pending) | `linux-maps; mae_linux_maps` |
| `linux.psaux.PsAux` | Partial (dedicated `linux-psaux` CLI and `mae_linux_psaux` view return PID, PPID, COMM, and ARGS for active leaders, including bracketed kernel-thread names; 1 MiB argument cap, missing-page handling, and image comparison pending) | `linux-psaux; mae_linux_psaux` |
| `linux.pscallstack.PsCallStack` | Partial (bounded saved-stack value scan; no module symbols or image comparison) | `linux-pscallstack` |
| `linux.pslist.PsList` | Partial (dedicated active-list view with Volatility-style offset, PID/TID/PPID, comm, UID/GID/EUID/EGID, profile-derived creation time from nanosecond task start fields plus timekeeper boot time, PID filtering, user threads followed through `thread_group` or `signal.thread_head`, comm decoration, and opt-in main executable reconstruction with missing-page reports; image comparison pending) | `linux-pslist; mae_linux_pslist` |
| `linux.psscan.PsScan` | Partial (profile-resolved physical `sched_class` pointer scan with Volatility PID/exit-state filters and an explicit aligned-scan fallback when signatures cannot resolve; profile coverage and image comparison pending) | `linux-psscan; mae_linux_psscan` |
| `linux.pstree.PsTree` | Partial (PID filtering, optional user-thread rows attached beneath TGID leaders through profile-described thread lists, and user/kernel `comm` decoration when `task_struct.flags` is profile-described; image comparison pending) | `linux-pstree` |
| `linux.ptrace.Ptrace` | Partial (profile-described task relationships; no image comparison) | `linux-ptrace` |
| `linux.sockscan.Sockscan` | Partial | `linux-tcp; linux-udp; linux-unix-sockets` |
| `linux.sockstat.Sockstat` | Partial (new `linux-sockstat` view reports process-visible socket family/type/protocol/state and attached filter/eBPF metadata; endpoints, network namespace IDs, unreferenced sockets, and image comparison remain pending) | `linux-sockstat` |
| `linux.tracing.ftrace.CheckFtrace` | Partial (x86 and x86_64 ftrace operations and function-filter hashes; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; unfiltered hooks, non-exact core function addresses, and image comparison pending) | `linux-ftrace` |
| `linux.tracing.perf_events.PerfEvents` | Partial (x86 and x86_64 profile-described per-task perf-event lists and BPF program names; image comparison pending) | `linux-perf-events` |
| `linux.tracing.tracepoints.CheckTracepoints` | Partial (x86 and x86_64 exact-profile tracepoint section and attached probe callbacks; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; core function symbol lookup and image comparison pending) | `linux-tracepoints` |
| `linux.tty_check.tty_check` | Partial (deprecated alias; x86 and x86_64 configured TTY/line-discipline walks report `receive_buf`, exact core symbols, and validated module ranges; profile-described `Elf32_Sym`/`Elf64_Sym` layouts enable exact or function-range module symbol names; image comparison pending) | `linux-check-tty` |
| `linux.vmaregexscan.VmaRegExScan` | Partial (Rust regex syntax; 64 MiB per-VMA scan cap; no image comparison) | `linux-vma-regex-scan` |
| `linux.vmcoreinfo.VMCoreInfo` | Partial (validated ELF-note scan; file offsets, no image comparison) | `linux-vmcoreinfo` |
| `linux.vmayarascan` | Partial (YARA-X scans readable process VMAs through supported x86/x86_64 page tables; oversize/unreadable VMAs, broader layouts, and image comparison pending) | `linux-vma-yara-scan` |

## Mac plugins (23)

| Volatility 3 plugin | MAE status | MAE path |
|---|---|---|
| `mac.bash.Bash` | Partial (profile-derived x86_64 history-entry scan; no image comparison) | `macos-bash` |
| `mac.check_syscall.Check_syscall` | Partial (ISF-described syscall handlers; kext attribution and image comparison pending) | `macos-kernel-tables` |
| `mac.check_sysctl.Check_sysctl` | Partial (ISF-described sysctl OID walk and basic values; handler attribution and image comparison pending) | `macos-sysctl` |
| `mac.check_trap_table.Check_trap_table` | Partial (ISF-described Mach trap handlers; kext attribution and image comparison pending) | `macos-kernel-tables` |
| `mac.dmesg.Dmesg` | Partial (x86_64 profile only; no image comparison yet) | `macos-dmesg` |
| `mac.ifconfig.Ifconfig` | Partial (x86_64 profile only; no image comparison yet) | `macos-ifconfig` |
| `mac.kauth_listeners.Kauth_listeners` | Partial (ISF-described scope listener arrays; callback attribution and image comparison pending) | `macos-kauth` |
| `mac.kauth_scopes.Kauth_scopes` | Partial (ISF-described scope list; callback attribution and image comparison pending) | `macos-kauth` |
| `mac.kevents.Kevents` | Partial (ISF-described per-process klist walks and recognized filter flags; image comparison pending) | `macos-kevents` |
| `mac.list_files.List_Files` | Partial (ISF-described mount vnode lists and parent paths; image comparison pending) | `macos-list-files` |
| `mac.lsmod.Lsmod` | Partial (ISF-described kmod list; no image comparison) | `macos-lsmod` |
| `mac.lsof.Lsof` | Partial (ISF-described descriptor table and vnode path traversal; image comparison pending) | `macos-lsof` |
| `mac.malfind.Malfind` | Partial (ISF-described executable mappings, vnode-pager backing paths, 64-byte process-page samples, bounded x86_64 disassembly, and optional bounded candidate dumps; non-vnode pager attribution and image comparison pending) | `macos-malfind` |
| `mac.mount.Mount` | Partial (ISF-described mountlist TAILQ; no image comparison) | `macos-mounts` |
| `mac.netstat.Netstat` | Partial | `macos-network` |
| `mac.proc_maps.Maps` | Partial | `macos-memory-regions` |
| `mac.psaux.Psaux` | Partial | `macos-process-arguments; macos-process-environment` |
| `mac.pslist.PsList` | Partial | `macos-processes` |
| `mac.pstree.PsTree` | Partial (tree rows include process-group ID, UID, and GID from the macOS process scan; tree behavior and image comparison remain pending) | `macos-pstree` |
| `mac.socket_filters.Socket_filters` | Partial (ISF-described filter callbacks; kext attribution and image comparison pending) | `macos-socket-filters` |
| `mac.timers.Timers` | Partial (ISF-described per-CPU clock queues; kext attribution and image comparison pending) | `macos-timers` |
| `mac.trustedbsd.Trustedbsd` | Partial (ISF-described policy callback tables; kext attribution and image comparison pending) | `macos-trustedbsd` |
| `mac.vfsevents.VFSevents` | Partial (ISF-described watcher table and 13 event flags; image comparison pending) | `macos-vfsevents` |

## Volatility 2.6.1 plugin classes (pinned source inventory)

The legacy baseline is the official [Volatility 2.6.1 release](https://github.com/volatilityfoundation/volatility/tree/2.6.1), pinned to commit `c67017651e3cc774b944203677d15411adb7c6e4`. The inventory below follows plugin classes that inherit from Volatility command classes in that source. The old framework requires Python 2 and could not be run in the current environment, so this is a source inventory rather than a runtime `--info` listing. MAE status still means feature relationship, not image-backed parity.

### Windows/shared (116 command classes)

| Volatility 2 command class | MAE status | MAE path |
|---|---|---|
| `bigpagepools.BigPools` | Partial (legacy `bigpagepools` CLI and `mae_bigpagepools` tool names enumerate allocated and freed PoolBigPageTable entries with tag filters; AMD64 matched-PDB layouts only, while legacy profile-distance discovery and x86 layouts remain pending) | `bigpagepools; mae_bigpagepools` |
| `bioskbd.BiosKbd` | Partial (reads queued BIOS keyboard ring entries from physical address 0x417 and returns ASCII/scan codes; consumed input and image comparison remain pending) | `windows-bioskbd` |
| `cmdline.Cmdline` | Partial | `windows-command-lines` |
| `connections.Connections` | Partial | `windows-network` |
| `connscan.ConnScan` | Partial | `windows-network` |
| `crashinfo.CrashInfo` | Partial (Windows crash-dump version, architecture, dump type, DTB, and KDBG metadata; bugcheck and timestamp fields pending) | `inspect` |
| `dlldump.DLLDump` | Partial (discovers loader-listed DLLs and reconstructs in-memory PEs for supported AMD64 processes; x86, manually mapped/unlinked DLLs, and disk-image comparison pending) | `dlldump` |
| `drivermodule.drivermodule` | Partial (associates supported Driver object candidates with linked kernel-module ranges by DriverStart; pool candidates can be stale, broader layouts and image comparison remain pending) | `windows-driver-module` |
| `dumpcerts.DumpCerts` | Partial (default mode scans readable VADs in supported Windows 7/XP and PDB-derived AMD64 processes with optional PID filter; `--physical` scans mapped image bytes; bounded X.509/PKCS candidates can be exported; full structure validation, OpenSSL subject parsing, and image comparison pending) | `dumpcerts` |
| `dumpfiles.DumpFiles` | Partial (committed named file-backed process VAD pages plus PDB-described resident DataSectionObject/ImageSectionObject pages and InitialVacbs, flat-array, and bounded sparse-tree SharedCacheMap VACBs; fixed/x86 layouts and unmapped content pending) | `windows-dumpfiles` |
| `envars.Envars` | Partial | `windows-envars` |
| `evtlogs.EvtLogs` | Partial (parses validated legacy EVT records from `.evt` files mapped in `services.exe` on XP SP2/SP3 x86; Windows 2003, EVTX, message-resource rendering, SID-name enrichment, and image comparison pending) | `evtlogs` |
| `filescan.DriverScan` | Partial | `windows-driver-objects` |
| `filescan.FileScan` | Partial | `windows-files` |
| `filescan.MutantScan` | Partial (Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus AMD64 matching-PDB pool/object/mutant/name-info fields; stale pool objects may remain, image comparison across PDB-backed builds pending) | `windows-mutants` |
| `filescan.PSScan` | Partial (physical EPROCESS candidate scans expose PID, parent, DTB, name, and times; Volatility pool-tag validation, complete layout coverage, and image comparison remain pending) | `processes` |
| `filescan.SymLinkScan` | Partial (AMD64 matching-PDB pool/object/symbolic-link layouts with ObjectType validation; stale/freed candidates may remain, image comparison across builds pending) | `windows-symlink-scan; windows_symlinkscan` |
| `getservicesids.GetServiceSids` | Partial (derives S-1-5-80 service SIDs from recovered active SYSTEM service keys; does not filter Volatility's bundled known-service names, image comparison pending) | `windows-service-sids` |
| `getsids.GetSIDs` | Partial (Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed token layouts plus PDB-described AMD64 layouts; built-in/domain-RID, ProfileList, and SYSTEM service-name resolution; image comparison and exact Volatility service alias coverage pending) | `windows-sids` |
| `gui/atoms.AtomScan` | Partial (bounded `AtmT` kernel-pool scan and string atom decoding for Windows 7 SP1 x64 and XP SP3 x86; broader profiles, full Volatility pool validation/sorting, and image comparison pending) | `atomscan; windows-atoms` |
| `gui/atoms.Atoms` | Partial (uses recovered `AtmT` pool candidates and string atom decoding; window-station/session association, other atom-table discovery paths, broader profiles, and image comparison pending) | `atoms; windows-atoms` |
| `gui/clipboard.Clipboard` | Partial (Windows 7 SP1 x64 session-zero clipboard formats linked to `TYPE_CLIPDATA` USER handles; bounded raw content and text decoding; other sessions and image comparison pending) | `windows-clipboard` |
| `gui/desktops.DeskScan` | Partial (Windows 7 SP1 x64 `Desk` pool candidates with desktop/station names, session, and first recovered PtiList process owner; other sessions and image comparison pending) | `windows-deskscan` |
| `gui/editbox.Editbox` | Partial (Windows 7 SP1 x64 Edit and ListBox controls with class-atom resolution, text, selection, password marker/legacy decoding, undo data, and list items; other sessions and image comparison pending) | `windows-editbox` |
| `gui/eventhooks.EventHooks` | Partial (Windows 7 SP1 x64 session-zero `TYPE_WINEVENTHOOK` objects with event ranges, callback offsets, targets, and recovered owner IDs; other sessions, module-name resolution, and image comparison pending) | `windows-eventhooks` |
| `gui/gahti.Gahti` | Partial (Windows 7 SP1 x64 GAHTI entries via identity-matched win32k PDB and PID 4; other sessions and image comparison pending) | `windows-gahti` |
| `gui/gditimers.GDITimers` | Partial (Windows 7 SP1 x64 session-zero `TYPE_TIMER` USER objects with PDB-described timer fields, callbacks, and recovered process owners; thread IDs, other sessions, and image comparison pending) | `windows-gditimers` |
| `gui/messagehooks.MessageHooks` | Partial (Windows 7 SP1 x64 session-zero desktop and thread hook arrays with bounded `phkNext` traversal, callback offsets, flags, and recovered owners; module-name translation and image comparison pending) | `windows-messagehooks` |
| `gui/screenshot.Screenshot` | Partial (visible Windows 7 SP1 x64 windows rendered as labeled window/client rectangles in bounded PNGs; application framebuffer pixels, broader releases/sessions, and image comparison pending) | `windows-screenshot; mae_windows_screenshot` |
| `gui/sessions.Sessions` | Partial (Windows 7 SP1 x64 GUI stations, desktops, and recovered desktop-thread owners grouped by session ID; `_MM_SESSION_SPACE` fields, paged-pool ranges, session images, all session processes, and image comparison pending) | `windows-gui-sessions` |
| `gui/userhandles.UserHandles` | Partial (Windows 7 SP1 x64 session-zero shared USER handle table with optional type/free filters; thread/process owner resolution, other sessions, and image comparison pending) | `windows-userhandles` |
| `gui/windows.WinTree` | Partial (Windows 7 SP1 x64 parent/child window hierarchy from the bounded `spwndNext`/`spwndChild` walk; other sessions and image comparison pending) | `windows-wintree` |
| `gui/windows.Windows` | Partial (Windows 7 SP1 x64 station/desktop window enumeration, bounded titles, procedures, and recovered process owners; other sessions and image comparison pending) | `windows-windows` |
| `gui/windowstations.WndScan` | Partial (named `Wind` window-station pool candidates on Windows 7 SP1 x64; desktop objects and other sessions pending) | `windows-windowstations` |
| `handles.Handles` | Partial | `windows-handles` |
| `hibinfo.HibInfo` | Partial (recognizes hibr/wake and parses PO_MEMORY_IMAGE header metadata, checks the first Xpress marker; hibernation decompression, CR registers, PEB/Windows version, and image comparison pending) | `hibinfo` |
| `hpakinfo.HPAKExtract` | Partial (extracts the PHYSDUMP section as a raw image from uncompressed or zlib-compressed HPAK containers; other sections, optional range selection, and image comparison pending) | `hpakextract` |
| `hpakinfo.HPAKInfo` | Partial (lists linked section metadata, validates payload bounds, and identifies PHYSDUMP; HPAK version validation and image comparison pending) | `hpakinfo` |
| `iehistory.IEHistory` | Partial (resident URL records match all 104 unique Windows 7 and 18 XP Volatility 2.6.1 records in supplied captures; DEST, opt-in LEAK, and opt-in REDR extraction added but those record types need image comparison; newer Windows layouts pending) | `windows-iehistory` |
| `imagecopy.ImageCopy` | Partial (exports mapped physical ranges as a flat raw address-space file with zero-filled gaps; unsupported physical maps and image comparison pending) | `layerwriter` |
| `imageinfo.ImageInfo` | Partial (container format, physical ranges, Windows dump architecture, DTB, and KDBG; profile suggestions and broader format metadata pending) | `inspect` |
| `joblinks.JobLinks` | Partial (matching AMD64 PDB `_EPROCESS.Job` and `_EJOB.ProcessListHead` traversal with reciprocal-link, ownership, cycle, and count checks; process session IDs, image paths, x86/fixed layouts, and image comparison pending) | `windows-joblinks` |
| `kdbgscan.KDBGScan` | Partial (AMD64 bounded physical candidate scan with PID 4 mapping checks; XP SP3 x86 active KDBG recovery through the validated KPCR.KdVersionBlock chain; exhaustive XP scanning, other x86 builds, encoded Windows 8+ KdCopyDataBlock discovery, profile suggestions, and image comparison pending) | `windows-kdbgscan` |
| `kpcrscan.KPCRScan` | Partial (active AMD64 processors via `KiProcessorBlock`, with PDB-described KPCR version/descriptor pointers and PRCB processor/thread pointers; no physical scan for orphaned KPCRs, x86 layouts, or image comparison) | `windows-kpcrs` |
| `machoinfo.MachOInfo` | Partial (detects little-endian 32-bit/64-bit Mach-O headers and reports segment file/memory ranges; image comparison pending) | `machoinfo` |
| `malware/apihooks.ApiHooks` | Partial (main-image IAT targets compared with recovered user-mode module ranges; forwarded exports and incomplete loader lists require review; DLL IATs, export-table/inline/Winsock/kernel hooks, other layouts, and image comparison pending) | `apihooks; windows-api-hooks` |
| `malware/callbacks.Callbacks` | Partial (AMD64 matching-PDB process/thread/image, bugcheck and registry callbacks plus bounded filesystem/shutdown/debug-print/PnP pool scans; `DbgkLkmdRegisterCallback`, x86, and image comparison pending; pool candidates may be stale) | `callbacks; windows-callbacks` |
| `malware/cmdhistory.CmdScan` | Partial | `windows-cmdscan` |
| `malware/cmdhistory.Consoles` | Partial | `windows-consoles` |
| `malware/devicetree.DeviceTree` | Partial (AMD64 matching-PDB Driver/DEVICE_OBJECT layouts with validated device/attachment chains; stale pool objects may remain, image comparison across builds pending) | `windows-device-tree` |
| `malware/devicetree.DriverIrp` | Partial (decodes 28 major-function dispatch addresses from supported Driver-object pool candidates with optional module/PDB attribution; image comparison pending) | `windows-driver-irp` |
| `malware/idt.GDT` | Partial (decodes CPU 0's 128 XP SP3 x86 GDT entries from the validated KPCR pointer; other x86 builds, additional processors, and image comparison pending) | `windows-idt-gdt` |
| `malware/idt.IDT` | Partial (decodes CPU 0's 256 XP SP3 x86 IDT gates and attributes handlers to linked modules when possible; other x86 builds, additional processors, PE section attribution, and image comparison pending) | `windows-idt-gdt` |
| `malware/impscan.ImpScan` | Partial (iced-x86 disassembly of main-image executable sections, matching indirect CALL/JMP sites to parsed IAT entries; loaded DLL/kernel ranges, caller-selected base/size, forwarded-export resolution, physical-offset mode, and image comparison pending) | `impscan; windows-imp-scan` |
| `malware/malfind.LdrModules` | Partial (file-backed VADs with validated PE headers compared against the three PEB loader lists; supported Windows 7/XP and PDB-derived AMD64 layouts only, private VADs and image comparison pending) | `windows-modules` |
| `malware/malfind.Malfind` | Partial (Windows 7/XP and PDB-derived AMD64 VAD candidates, RWX and dirty executable-page evidence, bounded VAD content checks, 64-byte samples, Volatility-style notes, x86/x64 disassembly, and optional per-candidate dumps; unlimited empty checks and image comparison pending) | `windows-malfind` |
| `malware/malfind.YaraScan` | Partial (YARA-X scan over mapped image chunks; exact pool/process layer semantics and image comparison pending) | `yara-scan` |
| `malware/psxview.PsXview` | Partial (physical EPROCESS candidate scan, active process list, PDB-backed PspCidTable checks, recovered CSRSS process-handle view, and fixed-layout pool ETHREAD owner PIDs; remaining views and image comparison pending) | `windows-psxview` |
| `malware/servicediff.ServiceDiff` | Partial (compares in-memory services.exe records with active SYSTEM service keys; reports additional mismatch classes beyond upstream's registry-only missing services; supported layouts and image comparison pending) | `servicediff; windows-svc-diff` |
| `malware/svcscan.SvcScan` | Partial | `windows-services` |
| `malware/threads.Threads` | Partial (Windows 7 SP1 x64 and XP SP3 x86 pool-tag scans plus PDB-derived AMD64 ETHREAD lists; broader builds and image comparison are pending) | `windows-threads` |
| `malware/timers.Timers` | Partial (AMD64 per-CPU timer-table traversal via matching PDB, validated KPCRs and PID 4 page tables; pre-Windows 7 timer tables, x86, and image comparison pending) | `timers; windows-timers` |
| `mbrparser.MBRParser` | Partial (signature-validated MBR and partition records from candidate sectors; Volatility-specific output parity and image comparison pending) | `windows-mbr-scan` |
| `mftparser.MFTParser` | Partial (FILE/BAAD carving and resident file metadata, with previews or opt-in full resident $DATA values capped at 16 MiB, and nonresident stream sizes; full data runs and image comparison pending) | `windows-mftscan` |
| `moddump.ModDump` | Partial (AMD64 loaded kernel module virtual image export with zero-filled unreadable pages and a missing-range manifest; no PE disk-layout reconstruction, XP x86 support, or image comparison) | `windows-kernel-module-dump` |
| `modscan.ModScan` | Partial | `windows-kernel-modules` |
| `modscan.ThrdScan` | Partial (pool-scans supported Windows 7/XP thread layouts and reports PID/TID, start address, and times; newer builds use active-list walks, so exact pool-scan and image parity remain pending) | `windows-threads` |
| `modules.Modules` | Partial (loaded list through `windows-kernel-modules`; AMD64 unloaded-driver ring through `windows-unloaded-modules`; x86 unloaded-driver layouts and image comparison pending) | `windows-kernel-modules; windows-unloaded-modules` |
| `modules.UnloadedModules` | Partial (reads AMD64 MmUnloadedDrivers records with name, start/end addresses, and time; x86 layouts and image comparison pending) | `windows-unloaded-modules` |
| `multiscan.MultiScan` | Partial (bundles nine MAE file, mutant, symlink, module, thread, atom, window-station, network, and callback scanners with independent status/diagnostics; driver-object, GUI-hook, connection/socket scans, unified pool pass, and image comparison pending) | `windows-multiscan` |
| `netscan.Netscan` | Partial | `windows-network` |
| `notepad.Notepad` | Partial (walks XP SP3 x86 notepad.exe default-heap segments and returns validated UTF-16 strings from extra-flagged entries; stale/unrelated candidates, other heap layouts, and image comparison pending) | `notepad` |
| `objtypescan.ObjTypeScan` | Partial (Windows 7 SP1 x64 `Obj\xd4` pool candidates; identity-matched PDB layout and canonical `ObpTypeObjectType` pointer validation) | `windows-objtypescan` |
| `patcher.Patcher` | Partial (pagescan XML constraints are matched on mapped 4 KiB pages and byte replacements are shown as read-only previews; writing patches and image comparison pending) | `patcher` |
| `pooltracker.PoolPeek` | Partial (Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed pool headers; tag, allocation-size, and pool-type filters with bounded header hexdumps; PDB headers, kernel virtual-layer scan, object validation, and image comparison pending) | `pool-peek` |
| `pooltracker.PoolTracker` | Partial (Windows major version 6 AMD64 full crash dumps and Windows 7 SP1 x64 raw images; reads KDBG PoolTrackTable with matching PDB layouts and returns paged/nonpaged alloc/free/byte counters; other raw builds, x86, XP/2003, bitmap images, pooltag.txt enrichment, and image comparison pending) | `windows-pool-tracker` |
| `privileges.Privs` | Partial (Windows 7 SP1 x64 and XP SP3 x86 fixed layouts plus PDB-described AMD64 token layouts; image comparison pending) | `windows-privileges` |
| `procdump.ProcDump` | Partial (automatically reads AMD64 PEB.ImageBaseAddress and reconstructs process executables with missing-page manifests; x86, Volatility disk-layout/unsafe/memory modes, and image comparison pending) | `procdump` |
| `pstree.PSTree` | Partial | `windows-pstree` (tree view; Volatility's extra process fields are not all present) |
| `raw2dmp.Raw2dmp` | Partial (creates an AMD64 full DMP from PDB-profiled Windows physical images, preserving mapped runs and KDBG metadata; x86, CPU context, bitmap/small dump formats, and image comparison pending) | `windows-raw2dmp` |
| `registry/amcache.AmCache` | Partial (bounded Amcache hive extraction from known registry branches; schema coverage and image comparison pending) | `windows-amcache` |
| `registry/auditpol.Auditpol` | Partial | `windows-auditpol` |
| `registry/dumpregistry.DumpRegistry` | Partial (exports recovered hive base blocks and stable storage to `.reg` files; volatile storage, transaction-log replay, image comparison, and some hive layouts remain pending) | `windows-dump-registry` |
| `registry/hivelist.HiveList` | Partial (returns only candidates validated as active HiveList members; incomplete reciprocal walks are reported; image comparison pending) | `windows-hivelist; mae_windows_hivelist` |
| `registry/hivescan.HiveScan` | Partial (forces pool/big-pool candidate scanning independently of active-list enumeration; stale/free candidates remain possible; image comparison pending) | `windows-hivescan; mae_windows_hivescan` |
| `registry/lsadump.CacheDump` | Partial (current NL$ cache entries; image comparison pending) | `windows-cachedump` |
| `registry/lsadump.HashDump` | Partial (local SAM LM/NT hashes; hive coverage and image comparison pending) | `windows-hashdump` |
| `registry/lsadump.LSADump` | Partial (named current LSA secrets; schema and image comparison pending) | `windows-lsadump` |
| `registry/printkey.HiveDump` | Partial | `windows-registry` |
| `registry/printkey.PrintKey` | Partial | `windows-registry` |
| `registry/shellbags.ShellBags` | Partial | `windows-shellbags` |
| `registry/shimcache.ShimCache` | Partial | `windows-shimcache` |
| `registry/shutdown.ShutdownTime` | Partial | `windows-shutdown-time` |
| `registry/userassist.UserAssist` | Partial | `windows-user-assist` |
| `sockets.Sockets` | Partial | `windows-network` |
| `sockscan.SockScan` | Partial (scans XP SP2/SP3 x86 TCPA pool records and reports validated local endpoints, PID, and creation time; Windows 2003, full candidate parity, and image comparison pending) | `sockscan` |
| `ssdt.SSDT` | Partial (native AMD64 KiServiceTable via matching PDB; Volatility 2 x86 and shadow/descriptor-table discovery, driver PDB names, and image comparison pending) | `windows-ssdt` |
| `strings.Strings` | Partial | `strings (no process mapping)` |
| `taskmods.DllList` | Partial | `windows-modules` |
| `taskmods.MemDump` | Partial | `read-process-memory (bounded read only)` |
| `taskmods.MemMap` | Partial (physical mapping across supported process page tables and optional packed per-process dump output; image comparison and exact legacy output semantics pending) | `windows-memmap` |
| `taskmods.PSList` | Partial | `processes` |
| `tcaudit.TrueCryptMaster` | Partial (recovers 64-byte master-key values and selected volume metadata from PDB-validated AMD64 TrueCrypt disk devices on Windows 10 build 19041/Windows 11 build 26100; x86, other builds, image comparison pending) | `truecryptmaster` |
| `tcaudit.TrueCryptPassphrase` | Partial (scans the loaded AMD64/x86 truecrypt.sys .data section for length-validated cached passphrases with printable-ASCII and zero-padding checks; broader product/version coverage and image comparison pending) | `windows-truecrypt-passphrase` |
| `tcaudit.TrueCryptSummary` | Partial (correlates process, kernel-module, service, symbolic-link, file-object, driver-object, and cached-passphrase evidence; TrueCrypt device-extension/master-key details, uninstall-version lookup, and image comparison pending) | `truecrypt-summary` |
| `timeliner.TimeLiner` | Partial (chronologically combines Windows MFT, registry, thread, unloaded-module, network, and session timestamps; Linux Bash history/boot time, process creation, and Lsof inode access/change/modification events; macOS Bash history; remaining Volatility timeline sources and image comparison pending) | `timeliner` |
| `vadinfo.VADDump` | Partial (single selected VAD export with zero-filled missing pages and hash; output comparison pending) | `windows-vad-dump` |
| `vadinfo.VADInfo` | Partial (Windows 7/XP fixed layouts and supported PDB-derived AMD64 VAD structures; broader legacy layouts and image comparison pending) | `windows-memory-regions` |
| `vadinfo.VADTree` | Partial (process VAD ranges are enumerated, but the tree visualization and Volatility-specific node details are not reproduced) | `windows-memory-regions` |
| `vadinfo.VADWalk` | Partial (supported Windows VAD layouts; no full Volatility output parity or image comparison) | `windows-memory-regions` |
| `vboxinfo.QemuInfo` | Partial (validates the QEMU CORE ELF note and lists fully file-backed PT_LOAD physical ranges; architecture-specific CPU-note details, profile discovery, and image comparison pending) | `qemuinfo` |
| `vboxinfo.VBoxInfo` | Partial (validates supported ELF64 VBCORE descriptor and lists fully file-backed PT_LOAD physical ranges; CPU-state notes, other core versions, profile discovery, and image comparison pending) | `vboxinfo` |
| `verinfo.VerInfo` | Partial (reads fixed file/product versions, flags, OS/type/date fields, and RT_VERSION string tables from loaded process/kernel PE images; Volatility's physical OriginalFilename scan and image comparison remain pending) | `windows-verinfo` |
| `vmwareinfo.VMwareInfo` | Partial (enumerates bounded VMSS/VMSN groups and tags, decodes scalar tag values, and validates memory runs for associated backing data; CPU-state and screenshot decoding plus image comparison pending) | `vmwareinfo` |
| `volshell.volshell` | Partial (interactive bounded file/physical reads, x86_64 four-level virtual reads, search and string inspection; Python expressions, LA57, and OS object layers pending) | `volshell` |
| `win10cookie.Win10Cookie` | Partial (reads the PDB-identified ObHeaderCookie through validated AMD64 kernel mappings; other architectures/layouts and image comparison remain pending) | `windows-ob-header-cookie` |

### Linux (72 command classes)

| Volatility 2 command class | MAE status | MAE path |
|---|---|---|
| `linux/apihooks.linux_apihooks` | Partial (x86/x86_64 PLT-resolved API entrypoints checked for JMP/CALL, MOV-immediate/JMP, and PUSH/RET redirects across process mappings; non-PLT imports, other instruction forms, and image comparison pending) | `linux-api-hooks` |
| `linux/arp.linux_arp` | Partial (x86 and x86_64 exact-profile IPv4/IPv6 neighbor hash-table traversal with device and MAC fields; legacy array and linked table heads supported; image comparison pending) | `linux-arp` |
| `linux/aslr_shift.linux_aslr_shift` | Partial (validated x86 and x86_64 init_task virtual/physical shifts relative to conventional architecture link bases; image comparison pending) | `linux-aslr-shift` |
| `linux/banner.linux_banner` | Partial | `linux-banner` |
| `linux/bash.linux_bash` | Partial | `linux-bash-history` |
| `linux/bash_hash.linux_bash_hash` | Partial | `linux-bash-hash` |
| `linux/check_afinfo.linux_check_afinfo` | Partial (modern x86 and x86_64 seq_operations globals; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; older afinfo layouts and image comparison pending) | `linux-check-afinfo` |
| `linux/check_creds.linux_check_creds` | Partial (active-task shared credential pointers; no image comparison) | `linux-check-creds` |
| `linux/check_evt_arm.linux_check_evt_arm` | Partial (32-bit ARM high-vector SWI instruction/literal checked against exact-profile vector_swi and its syscall-table ADD signature; LPAE/page-table walking, VBAR relocation, KASLR, and image comparison pending) | `linux-check-evt-arm; mae_linux_check_evt_arm` |
| `linux/check_fops.linux_check_fop` | Partial (x86 and x86_64 open-file and mounted-inode file_operations handlers compared with kernel text and validated module ranges; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; procfs walks, kernel slab file-cache scanning, and image comparison pending) | `linux-check-fops` |
| `linux/check_idt.linux_check_idt` | Partial (x86 and x86_64 IDT gates, exact core symbols, and unique validated module-range attribution; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; image comparison pending) | `linux-check-idt` |
| `linux/check_inline_kernel.linux_check_inline_kernel` | Partial (x86_64 core-kallsyms function prologues plus modern network `seq_operations`, syscall table, open-file/mounted-inode `file_operations`, and recursive `proc_root` procfs handlers checked for direct JMP/CALL, MOV-immediate/JMP, and PUSH/RET redirects outside core/module `.text`; `proc_mnt`, proc-net protocol collections, module function symbols, other architectures, and image comparison pending) | `linux-check-inline-kernel` |
| `linux/check_modules.linux_check_modules` | Partial (x86 and x86_64 module_kset walk with Volatility's kobject reference-count threshold, compared by name with a complete active module list; image comparison pending) | `linux-check-modules` |
| `linux/check_syscall.linux_check_syscall` | Partial (x86 and x86_64 syscall handlers checked against exact core symbols and visible/unlisted module ranges; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names, with syscall names from captured resident unistd headers or handler-symbol prefixes; image comparison pending) | `linux-check-syscall; mae_linux_check_syscall` |
| `linux/check_syscall_arm.linux_check_syscall_arm` | Partial (32-bit ARM syscall count derived from vector_swi and sys_call_table handlers compared with exact-profile symbols via conventional PAGE_OFFSET mappings; ARM page-table walking, KASLR, broader profiles, and image comparison pending) | `linux-check-syscall-arm; mae_linux_check_syscall_arm` |
| `linux/cpuinfo.linux_cpuinfo` | Partial (x86 and x86_64 exact-profile online CPU bitmap and cpuinfo_x86 vendor/model fields; per-CPU path or boot_cpu_data fallback; image comparison pending) | `linux-cpuinfo` |
| `linux/dentry_cache.linux_dentry_cache` | Partial (walks allocated objects in legacy full/partial dentry SLAB lists; optional `--unallocated` recovers objects on partial/free lists and reconstructs parent paths plus available inode fields; x86 cache root is validated through captured page tables; SLUB, bodyfile formatting, and image comparison pending) | `linux-dentry-cache` |
| `linux/dmesg.linux_dmesg` | Partial | `linux-dmesg` |
| `linux/dump_map.linux_dump_map` | Partial (streams a selected VMA or all recovered process VMAs to separate files; zero-fills/reports unavailable page ranges; image comparison pending) | `linux-dump-map; linux-dump-maps; mae_linux_dump_maps` |
| `linux/elfs.linux_elfs` | Partial (validates PT_LOAD/PT_DYNAMIC, emits ELF load extents and runtime SONAME/DT_NEEDED data; malformed/read-unavailable metadata is counted; mapped-file dump and image comparison pending) | `linux-elfs; mae_linux_elfs` |
| `linux/enumerate_files.linux_enumerate_files` | Partial | `linux-find-files` |
| `linux/find_file.linux_find_file` | Partial | `linux-find-files` |
| `linux/getcwd.linux_getcwd` | Partial (x86 and x86_64 exact-profile `task_struct.fs` and `fs_struct.pwd` paths for recovered task candidates; image comparison pending) | `linux-getcwd` |
| `linux/hidden_modules.linux_hidden_modules` | Partial (validated candidates absent from the active list; Volatility module-allocation bounds/alignment and image comparison are pending) | `linux-hidden-modules` |
| `linux/ifconfig.linux_ifconfig` | Partial (x86 and x86_64 ISF paths; no image comparison yet) | `linux-network-interfaces` |
| `linux/info_regs.linux_info_regs` | Partial (x86 and x86_64 saved context-switch register slots read below profile-described `thread_struct.sp0`; image comparison pending) | `linux-info-regs` |
| `linux/iomem.linux_iomem` | Partial (x86_64 plus x86 32-bit PAE/non-PAE page walks with a validated `init_task` anchor; exact profile and resource-field coverage plus image comparison pending) | `linux-iomem` |
| `linux/kernel_opened_files.linux_kernel_opened_files` | Partial (lists process file-descriptor references; global dentry-cache comparison, VMA-backed file references, Volatility dentry filters, and image comparison pending) | `linux-kernel-opened-files` |
| `linux/keyboard_notifiers.linux_keyboard_notifiers` | Partial (x86 and x86_64 atomic notifier chain walks, exact core symbols, and module core-range attribution; profile-described `Elf32_Sym`/`Elf64_Sym` tables resolve exact or function-range module names; image comparison pending) | `linux-keyboard-notifiers` |
| `linux/ld_env.linux_dynamic_env` | Partial (process `mm_struct.env_start/env_end` extraction through supported user page tables; Volatility's Bash-specific helper and image comparison pending) | `linux-dynamic-env` |
| `linux/ldrmodules.linux_ldrmodules` | Partial (x86/x86_64 ELF-at-VMA-start view compared with dynamic-loader link_map by process/load address; image comparison pending) | `linux-ldr-modules` |
| `linux/libc_env.linux_bash_env` | Partial (process `mm_struct.env_start/env_end` extraction through supported user page tables; Volatility's Bash-specific helper and image comparison pending) | `linux-bash-env` |
| `linux/library_list.linux_library_list` | Partial (ELF dynamic tables and loader link_map traversal through process page tables; Volatility 2 row parity and image comparison pending) | `linux-library-list` |
| `linux/librarydump.linux_librarydump` | Partial (rebuilds loaded ELF images from PT_LOAD mappings with ASLR load bias; zero-fills unreadable 4 KiB chunks and reports them; image comparison pending) | `linux-librarydump` |
| `linux/lime.LiMEInfo` | Implemented, parity pending | `linux-lime-info; mae_linux_lime_info` |
| `linux/linux_strings.linux_strings` | Partial (maps captured physical strings to profile-derived process user virtual mappings; kernel/module mappings and image comparison pending) | `linux-strings` |
| `linux/linux_truecrypt.linux_truecrypt_passphrase` | Partial (scans truecrypt process heaps for bounded PASSPHRASE structures; unsupported versions and image comparison pending) | `linux-truecrypt-passphrase` |
| `linux/linux_volshell.linux_volshell` | Partial (shared interactive raw shell with x86_64 four-level virtual reads; Linux profile object access, LA57, and ARM paging pending) | `linux-volshell` alias |
| `linux/linux_yarascan.linux_yarascan` | Partial (YARA-X scan over mapped image chunks; process-VMA semantics and image comparison pending) | `yara-scan` |
| `linux/list_raw.linux_list_raw` | Partial (walks legacy `packet_sklist` and matches socket inode numbers to process descriptors; per-network-namespace lists and image comparison pending) | `linux-list-raw` |
| `linux/lsmod.linux_lsmod` | Partial | `linux-modules` |
| `linux/lsmod.linux_moddump` | Partial (reconstructs bounded x86 ELF32 and x86_64 ELF64 section images from profile-described addresses; inferred size bounds, missing symbol/relocation reconstruction, and image comparison remain pending) | `linux-moddump` |
| `linux/lsof.linux_lsof` | Partial (process/path/FD parity already recorded for the 2.6.1 Ulysses and Ubuntu 6.5 x64 references; dedicated view adds inode device/type/mode/size/timestamps, thread rows, and files-only filtering; complete thread-list coverage and field-level comparison pending) | `linux-lsof; mae_linux_lsof` |
| `linux/malfind.linux_malfind` | Partial (RWX, anonymous RX, and first executable dirty page; 64-byte previews with bounded x86/x64 disassembly; optional bounded VMA/page dumps; image comparison pending) | `linux-malfind` |
| `linux/mount.linux_mount` | Partial (active process-owned mount namespaces, mount/parent IDs, paths, filesystem/device metadata, and propagation fields where profile layouts are available; Volatility field-format parity, unowned namespaces, and image comparison pending) | `linux-mount` alias; `linux-mount-cache` |
| `linux/mount_cache.linux_mount_cache` | Partial (enumerates allocated and optional unallocated mount/vfsmount objects from legacy SLAB caches; reconstructs mount paths and read-only state when profile fields and pages are available; global SLUB cache scan and image comparison pending) | `linux-mount-cache` |
| `linux/netfilter.linux_netfilter` | Partial (modern x86 and x86_64 IPv4/IPv6 per-network-namespace hook arrays; older layouts, ARP, bridge, DECnet, NETDEV hooks, and image comparison are pending) | `linux-netfilter` |
| `linux/netscan.linux_netscan` | Partial (combined `linux-netscan` CLI and `mae_linux_netscan` MCP tool expose one-pass IPv4/IPv6 TCP, UDP, and non-TCP/UDP Internet socket candidates with endpoint and owner data; TCP/UDP active-table data is included; AF_UNIX/packet sockets are outside this plugin and image comparison remains pending) | `linux-netscan; mae_linux_netscan` |
| `linux/netstat.linux_netstat` | Partial (combined `linux-netstat` CLI and `mae_linux_netstat` MCP view share process and descriptor data across TCP, UDP, Unix, and legacy global packet-socket scans; per-network-namespace packet lists and image comparison remain pending) | `linux-netstat; mae_linux_netstat` |
| `linux/pidhashtable.linux_pidhashtable` | Partial (profile-selected XArray initial PID namespace IDR or legacy `pid_hash`/`pidhash_shift` buckets with parent PID and optional exact-profile `group_leader` pointers; radix-tree IDR, nested namespaces, and image comparison pending) | `linux-pid-hash-table` |
| `linux/pkt_queues.linux_pkt_queues` | Partial (exports contiguous packet buffers from process-visible socket receive/write queues with per-queue packet lengths and hashes; kernel-only sockets, nonlinear fragments, 32-bit validation, and comparison pending) | `linux-pkt-queues` |
| `linux/plthook.linux_plthook` | Partial (little-endian ELF32 `R_386_JMP_SLOT` and ELF64 `R_X86_64_JUMP_SLOT` targets checked against the same ELF, main executable, and loaded transitive `DT_NEEDED` closure with SONAME aliases; other architectures/relocations and image comparison pending) | `linux-plthook` |
| `linux/proc_maps.linux_proc_maps` | Partial (dedicated `linux-proc-maps` CLI and `mae_linux_proc_maps` tool force legacy `mm_struct.mmap` linked-list traversal without falling back to red-black or maple trees; image comparison pending) | `linux-proc-maps; mae_linux_proc_maps` |
| `linux/proc_maps_rb.linux_proc_maps_rb` | Partial (dedicated `linux-proc-maps-rb` CLI and `mae_linux_proc_maps_rb` tool force `mm_struct.mm_rb` traversal without falling back to VMA lists or maple trees; image comparison pending) | `linux-proc-maps-rb; mae_linux_proc_maps_rb` |
| `linux/procdump.linux_procdump` | Partial (rebuilds the main executable from `mm_struct.start_code` and PT_LOAD mappings; zero-fills unreadable chunks and reports them; output and image comparison pending) | `linux-procdump` |
| `linux/process_hollow.linux_process_hollow` | Partial (compares defined executable function bytes with a supplied known-good ELF at a selected base; relocations, stripped binaries, and image comparison remain pending) | `linux-process-hollow` |
| `linux/psaux.linux_psaux` | Partial (dedicated PsAux rows with active-list filtering and profile-derived PPID/arguments; Bash-specific compatibility, missing-page handling, and image comparison pending) | `linux-psaux; mae_linux_psaux` |
| `linux/psenv.linux_psenv` | Partial (dedicated `linux-psenv` CLI and `mae_linux_psenv` return process name, PID, and joined Environment text; follows Volatility 2's small-range guard and single-`=` parsing, with extra lookahead-byte behavior and image comparison pending) | `linux-psenv; mae_linux_psenv` |
| `linux/pslist.linux_memmap` | Partial (VMA virtual addresses resolved to physical leaf mappings with capture-byte availability; no page-content export or image comparison) | `linux-memmap` |
| `linux/pslist.linux_pslist` | Partial (dedicated active-list view with Volatility-style offset, physical DTB from profile-described `mm_struct.pgd`, PID/TID/PPID, comm, UID/GID/EUID/EGID, creation time, PID filtering, optional threads, and comm decoration; unreadable roots remain null and image comparison is pending) | `linux-pslist; mae_linux_pslist` |
| `linux/pslist_cache.linux_pslist_cache` | Partial (dedicated legacy SLAB task_struct cache walk with PID filtering, allocation state, optional free objects, and active-list cross-check; SLUB and image comparison pending) | `linux-pslist-cache; mae_linux_pslist_cache` |
| `linux/psscan.linux_psscan` | Partial (uses profile-resolved `sched_class` pointer signatures and Volatility PID/exit_state filters when exact symbols resolve; aligned candidate scan is an explicit fallback; profile coverage and image comparison remain pending) | `linux-psscan; mae_linux_psscan` |
| `linux/pstree.linux_pstree` | Partial (multi-PID filtering, optional user-thread rows, and user/kernel `comm` decoration when `task_struct.flags` is profile-described; Volatility 2 credential columns and image comparison pending) | `linux-pstree` |
| `linux/psxview.linux_psxview` | Partial (physical task candidates compared with the active task list, supported initial PID namespace XArray or legacy PID-hash view, allocated legacy task_struct SLAB cache objects, parent pointers, thread leaders, and `sched_class` pointer-scan candidates; SLUB, radix-tree PID tables, nested namespaces, and image comparison remain pending) | `linux-psxview` |
| `linux/recover_filesystem.linux_recover_filesystem` | Partial (mounted regular files reconstructed into a bounded archive; unlinked inode recovery, metadata, and image comparison pending) | `linux-recover-fs` |
| `linux/route_cache.linux_route_cache` | Partial (legacy x86 and x86_64 `rt_hash_mask`/`rt_hash_table` IPv4 route-chain traversal; unsupported when symbols are absent, including modern kernels after route-cache removal; image comparison pending) | `linux-route-cache` |
| `linux/sk_buff_cache.linux_sk_buff_cache` | Partial (exports contiguous packet buffers from allocated legacy `skbuff_head_cache` and `skbuff_fclone_cache` objects; optional `--unallocated`; x86 cache root is validated through captured page tables; SLUB, nonlinear fragments, and full comparison pending) | `linux-sk-buff-cache` |
| `linux/slab_info.linux_slabinfo` | Partial (legacy SLAB cache summaries from exact-release ISF/DWARF profiles; x86 and x86_64 roots are validated through captured page tables; SLUB and image comparison pending) | `linux-slabinfo` |
| `linux/threads.linux_threads` | Partial (verified active process leaders and profile-described user-thread lists; process/thread offsets, names, classifications, TGIDs, and leader UID/GID/EUID; legacy `thread_info.addr_limit` at the Volatility 2 +8 offset on pre-5.10 kernels when physical offsets are available; kernel-thread-group traversal, newer layout parity, and image comparison pending) | `linux-threads; mae_linux_threads` |
| `linux/tmpfs.linux_tmpfs` | Partial (lists allocated tmpfs mounts from the legacy SLAB mount cache and recovers selected mounted regular files into a gzip USTAR archive; SLUB, dentry-tree fidelity, symlinks/special files, and image comparison pending) | `linux-tmpfs` |
| `linux/tty_check.linux_check_tty` | Partial (x86 and x86_64 ISF tty driver/line-discipline callbacks compared with exact core symbols and validated module ranges; profile-described `Elf32_Sym`/`Elf64_Sym` layouts enable exact or function-range module symbol lookup, capped at 4,096 symbols per module; image comparison pending) | `linux-check-tty` |
| `linux/vma_cache.linux_vma_cache` | Partial (enumerates allocated vm_area_struct objects from legacy SLAB, with optional `--unallocated` support for freed objects; reports profile-available ranges, process owners, and file paths; x86 cache root is validated through captured page tables; SLUB and complete Volatility output comparison pending) | `linux-vma-cache` |

### Mac (77 command classes)

| Volatility 2 command class | MAE status | MAE path |
|---|---|---|
| `mac/adiummsgs.mac_adium` | Partial (bounded sender/time/message span extraction from writable private Adium process mappings; narrow/wide markers and create-only exports; backing paths and image comparison pending) | `macos-adium` |
| `mac/apihooks.mac_apihooks` | Partial (x86_64 dyld regular/lazy bind streams resolved and checked against dependency image ranges; first four target instructions checked for direct JMP/CALL, MOV-immediate/JMP, or PUSH/RET redirects; chained fixups, threaded binds, other image mappings/architectures, and image comparison pending) | `macos-apihooks; mae_macos_apihooks` |
| `mac/apihooks_kernel.mac_apihooks_kernel` | Partial (x86_64 XNU syscall and Mach trap handlers checked for early direct JMP/CALL redirects; kernel/kext-wide function scans, call-reference analysis, trap permissions, other architectures, and image comparison pending) | `macos-kernel-api-hooks; mae_macos_kernel_apihooks` |
| `mac/arp.mac_arp` | Partial (ISF-described llinfo_arp list and linked IPv4 route records with link-layer gateways and interfaces; normalized time/expiry/delta, broader releases, and image comparison pending) | `macos-arp` |
| `mac/bash.mac_bash` | Partial (timestamped history entries recovered from active Bash-family process memory; supported shell structure layouts and image comparison pending) | `macos-bash` |
| `mac/bash_env.mac_bash_env` | Partial (deprecated Volatility 2 view mapped to initial-stack environment recovery; Bash-specific runtime tables and image comparison pending) | `macos_bash_env` / `macos-process-environment` |
| `mac/bash_hash.mac_bash_hash` | Partial (recovers 64-bucket command-to-path tables from writable private x86_64 Bash process regions; heap-only discovery, other Bash/macOS versions, and image comparison pending) | `macos-bash-hash` |
| `mac/calendar.mac_calendar` | Partial (carves accepted local Calendar event records from image bytes; Calendar process-private shared/global events and stale-record validation pending) | `macos-calendar` |
| `mac/check_fop.mac_check_fop` | Partial (exact-banner ISF vfstbllist/vfsops and vnode operation vector traversal; exact kernel symbols named; kext attribution, broader releases, and image comparison pending) | `macos-check-fop` |
| `mac/check_mig_table.mac_check_mig_table` | Partial (exact-banner ISF mig_buckets array with non-null routine indices/addresses and exact kernel symbol matches; kext attribution, profiles without described entry layout, broader releases, and image comparison pending) | `macos-check-mig-table` |
| `mac/check_syscall_shadow.mac_check_syscall_shadow` | Partial (exact-banner x86_64 disassembly of syscall dispatch functions and RIP-relative ADD/CMP references compared with sysent; 32-bit layouts, broader releases, and image comparison pending) | `macos-check-syscall-shadow` |
| `mac/check_syscall_table.mac_check_syscalls` | Partial (ISF-described syscall handlers; kext attribution and image comparison pending) | `macos-kernel-tables` |
| `mac/check_sysctl.mac_check_sysctl` | Partial (ISF-described sysctl OID walk and basic values; handler attribution and image comparison pending) | `macos-sysctl` |
| `mac/check_trap_table.mac_check_trap_table` | Partial (ISF-described Mach trap handlers; kext attribution and image comparison pending) | `macos-kernel-tables` |
| `mac/classes.mac_kernel_classes` | Partial (walks Mavericks 10.9.3 x64 sAllClassesDict and bounded OSMetaClass vtables, with kernel symbol/kext attribution; other releases and image comparison pending) | `macos-kernel-classes` |
| `mac/compressed_swap.mac_compressed_swap` | Partial (recovers resident Mavericks 10.9.3 x64 raw and WKdm 4 KiB pages; on-disk segments, other releases/codecs, and image comparison pending) | `macos-compressed-swap` |
| `mac/contacts.mac_contacts` | Partial (scans writable private x86_64 process mappings for SQLite 3 headers and bounded `:ABPerson` records; backing paths and image comparison pending) | `macos-contacts` |
| `mac/dead_procs.mac_dead_procs` | Partial (walks free elements in the `proc` zone and reports residual PID/parent/name/state plus UID/GID/PGID and active-list overlap; stale/reused records, broader profiles, and image comparison pending) | `macos-dead-procs` |
| `mac/dead_sockets.mac_dead_sockets` | Partial (walks free elements in the `socket` zone and decodes AF_UNIX paths and TCP/UDP/Internet PCB endpoints/state; stale/reused structures, broader profiles, and image comparison pending) | `macos-dead-sockets` |
| `mac/dead_vnodes.mac_dead_vnodes` | Partial (walks free elements in the `vnodes` zone and reports residual vnode metadata/path, cross-checking active mount lists; stale/reused structures, broader profiles, and image comparison pending) | `macos-dead-vnodes` |
| `mac/devfs.mac_devfs` | Partial (examines active-mount character/block device vnodes, major-indexed cdevsw callbacks, and exact kernel-symbol/kmod attribution; freed devfs nodes, broader profiles, and image comparison pending) | `macos-devfs` |
| `mac/dlyd_maps.mac_dyld_maps` | Partial (Mavericks 10.9.3 x64 dyld image-info arrays with PID, process name, load address, and image path; other releases, malformed/missing metadata cases, and broader output comparison pending) | `macos-dyld-maps` |
| `mac/dmesg.mac_dmesg` | Implemented, parity pending | `macos-dmesg` |
| `mac/dump_files.mac_dump_file` | Partial (exports cached vnode UBC pages at file offsets; missing pages are zero-filled and reported; other releases and image comparison pending) | `macos-dump-file` |
| `mac/dump_map.mac_dump_maps` | Partial (exports one selected x86_64 process vm_map region with unreadable pages zero-filled and reported; automatic all-map output, other architectures, and image comparison pending) | `macos-dump-map` |
| `mac/find_aslr_shift.mac_find_aslr_shift` | Partial (reports validated KASLR slide derived from a locally available exact-banner ISF; historical profile catalog and Catfish-based detection pending) | `macos-profile` / `macos_find_aslr_shift` |
| `mac/get_profile.mac_get_profile` | Partial (identifies a locally available exact-banner ISF after validating Darwin banner, kernel version fields, and BootPML4-derived slide; Volatility 2 profile catalog and Catfish-based guesses pending) | `macos-profile` / `macos_get_profile` |
| `mac/gkextmap.mac_lsmod_kext_map` | Partial (walks exact-profile `g_kext_map`, checks mapped 64-bit Mach-O headers, and correlates ranges with linked kmod records; independent symbol resolution, broader releases, and image comparison pending) | `macos-gkextmap` |
| `mac/ifconfig.mac_ifconfig` | Partial (x86_64 profile only; no image comparison yet) | `macos-ifconfig` |
| `mac/interest_handlers.mac_interest_handlers` | Partial (walks Mavericks 10.9.3 x64 gRegistryRoot and child registry links, returning interest callbacks and kernel symbol/kext attribution; other releases and image comparison pending) | `macos-interest-handlers` |
| `mac/ip_filters.mac_ip_filters` | Partial (walks exact-profile IPv4/IPv6 filter queues and reports non-null input/output/detach callbacks with exact kernel symbol and loaded kext range attribution; broader releases and image comparison pending) | `macos-ip-filters` |
| `mac/kevents.mac_kevents` | Partial (ISF-described per-process klist walks and recognized filter flags; image comparison pending) | `macos-kevents` |
| `mac/keychaindump.mac_keychaindump` | Partial (securityd 1 MiB map signature scan and bounded 24-byte key-buffer recovery; keychain-file validation and image comparison pending) | `macos-keychain` |
| `mac/ldrmodules.mac_ldrmodules` | Partial (Mavericks 10.9.3 x64 Mach-O headers at vm_map range starts joined with dyld images by PID/load address; vnode-pager paths resolved where readable; other pager types, other releases, and image comparison pending) | `macos-ldrmodules` |
| `mac/librarydump.mac_librarydump` | Partial (exports dyld-reported 64-bit Mach-O image segments for each process or a caller-supplied base; hidden/manual images, disk-layout reconstruction, other architectures, and image comparison pending) | `macos-librarydump` |
| `mac/list_files.mac_list_files` | Partial (ISF-described mount vnode lists and parent paths; image comparison pending) | `macos-list-files` |
| `mac/list_kauth_listeners.mac_list_kauth_listeners` | Partial (ISF-described scope listener arrays; callback attribution and image comparison pending) | `macos-kauth` |
| `mac/list_kauth_scopes.mac_list_kauth_scopes` | Partial (ISF-described scope list; callback attribution and image comparison pending) | `macos-kauth` |
| `mac/list_raw.mac_list_raw` | Partial (rawcb_list_head sockets joined to DTYPE_SOCKET descriptors from active global-task processes; other releases and image comparison pending) | `macos-list-raw` |
| `mac/list_zones.mac_list_zones` | Partial (traverses `_first_zone` or fixed `zone_array`, reporting name, active/free counts, and element size; other profiles and image comparison pending) | `macos-list-zones` |
| `mac/lsmod.mac_lsmod` | Partial (ISF-described kmod list; no image comparison) | `macos-lsmod` |
| `mac/lsmod_iokit.mac_lsmod_iokit` | Partial (walks the Mavericks 10.9.3 x64 loaded-kext OSArray and returns OSKext paths, raw version values, and kmod links; other releases, version decoding, and image comparison pending) | `macos-lsmod-iokit` |
| `mac/lsof.mac_lsof` | Partial (ISF-described descriptor table and vnode path traversal; image comparison pending) | `macos-lsof` |
| `mac/mac_strings.mac_strings` | Partial (physical strings attributed to captured x86_64 process user VMAs, recovered loaded-kext ranges, and validated kernel core text; kernel data, other architectures, and image comparison pending) | `macos-strings` |
| `mac/mac_volshell.mac_volshell` | Partial (shared interactive raw shell with x86_64 four-level virtual reads; macOS profile object access pending) | `mac-volshell` alias |
| `mac/mac_yarascan.mac_yarascan` | Partial (YARA-X scan over mapped image chunks; process-VMA semantics and image comparison pending) | `yara-scan` |
| `mac/machine_info.mac_machine_info` | Partial (kernel version, RAM size, and CPU counts from exact-banner ISF-described `machine_info`; initial Mavericks x64 path only, image comparison pending) | `macos-machine-info` |
| `mac/malfind.mac_malfind` | Partial (ISF-described executable mappings, vnode-pager backing paths, 64-byte process-page samples, bounded x86_64 disassembly, and optional bounded candidate dumps; non-vnode pager attribution and image comparison pending) | `macos-malfind` |
| `mac/memdump.mac_memdump` | Partial (exports readable x86_64 process vm_map pages into per-process dumps with segment maps; unreadable pages omitted, per-process bounds, other architectures, and image comparison pending) | `macos-memdump` |
| `mac/moddump.mac_moddump` | Partial (linked kexts selected by name regex and dumped from kmod_info address/size; unreadable pages zero-filled and reported; unlinked kexts, reconstructed Mach-O, broader releases, and image comparison pending) | `macos-moddump` |
| `mac/mount.mac_mount` | Partial (ISF-described mountlist TAILQ; no image comparison) | `macos-mounts` |
| `mac/netconns.mac_network_conns` | Partial | `macos-network` |
| `mac/netstat.mac_netstat` | Partial | `macos-network` |
| `mac/notesapp.mac_notesapp` | Partial (bounded HTML records from writable private Notes process mappings; create-only exports; backing paths and image comparison pending) | `macos-notes` |
| `mac/notifiers.mac_notifiers` | Partial (walks the Mavericks 10.9.3 x64 `gNotifications` dictionary and reports notification keys, service matches, handler addresses, and symbol/kext attribution; other releases and image comparison pending) | `macos-notifiers` |
| `mac/orphan_threads.mac_orphan_threads` | Partial (continuations classified against kernel core text, loaded-kext ranges, and owning process vm_map; backing paths, detached threads, and image comparison pending) | `macos-orphan-threads` |
| `mac/pgrp_hash_table.mac_pgrp_hash_table` | Partial (ISF-described pgrphashtbl, pgrp chains, and proc membership lists; other releases and image comparison pending) | `macos-pgrp-hash` |
| `mac/session_hash_table.mac_list_sessions` | Partial (ISF-described sesshashtbl chains and session leaders; other releases and image comparison pending) | `macos-sessions` |
| `mac/pid_hash_table.mac_pid_hash_table` | Partial (ISF-described PID buckets and proc.p_hash chains; other releases and image comparison pending) | `macos-pid-hash` |
| `mac/print_boot_cmdline.mac_print_boot_cmdline` | Partial (reads `_PE_state.bootArgs.CommandLine` through an exact-banner ISF and captured x86_64 page tables; broader macOS releases and image comparison pending) | `macos-boot-args` |
| `mac/proc_maps.mac_proc_maps` | Partial | `macos-memory-regions` |
| `mac/procdump.mac_procdump` | Partial (exports the first dyld image's 64-bit mapped Mach-O segments with zero-filled missing ranges and hashes; p_textvp vnode selection, other architectures, disk-layout reconstruction, and image comparison pending) | `macos-procdump` |
| `mac/psaux.mac_psaux` | Partial | `macos-process-arguments` |
| `mac/psenv.mac_psenv` | Partial | `macos-process-environment (initial stack only)` |
| `mac/pslist.mac_pslist` | Partial | `macos-processes` |
| `mac/pstasks.mac_tasks` | Partial (independent global tasks queue with BSD process fields and link validation; standalone tasks, other releases, and image comparison pending) | `macos-tasks` |
| `mac/pstree.mac_pstree` | Partial (tree rows include process-group ID, UID, and GID from the macOS process scan; tree behavior and image comparison remain pending) | `macos-pstree` |
| `mac/psxview.mac_psxview` | Partial (allproc, global task-queue, PID-hash, process-group-hash, and session-leader cross-view with metadata conflicts; image comparison pending) | `macos-psxview` |
| `mac/recover_filesystem.mac_recover_filesystem` | Partial (recreates safe paths for active mounted vnodes and exports regular-file UBC cache pages; missing pages are zero-filled and reported; resource forks, metadata, other releases, and image comparison pending) | `macos-recover-filesystem` |
| `mac/route.mac_route` | Partial (ISF-described IPv4 radix tree, route keys, gateways, interface names, packet counters, and raw XNU time fields; IPv6 routes, formatted time/expiry/delta, broader releases, and image comparison pending) | `macos-routes` |
| `mac/socket_filters.mac_socket_filters` | Partial (ISF-described filter callbacks; kext attribution and image comparison pending) | `macos-socket-filters` |
| `mac/threads.mac_threads` | Partial (active-process task thread queues with IDs, states, priorities, continuation addresses, and kernel stacks; user stack mappings, registers, continuation symbol attribution, orphan threads, and image comparison pending) | `macos-threads` |
| `mac/threads_simple.mac_threads_simple` | Partial (active-process task thread queues with IDs, priorities, and continuation addresses; start times, handler mapping, other releases, and image comparison pending) | `macos-threads` |
| `mac/timers.mac_timers` | Partial (ISF-described per-CPU clock queues; kext attribution and image comparison pending) | `macos-timers` |
| `mac/trustedbsd.mac_trustedbsd` | Partial (ISF-described policy callback tables; kext attribution and image comparison pending) | `macos-trustedbsd` |
| `mac/version.mac_version` | Partial (embedded Darwin version banners with offsets; active-kernel validation and image comparison pending) | `macos-version` |
| `mac/vfsevents.mac_vfsevents` | Partial (ISF-described watcher table and 13 event flags; image comparison pending) | `macos-vfsevents` |

## Immediate gaps

1. Image-compare Linux `iomem` and network-interface extraction on supported x86_64 captures, then compare macOS `dmesg`/`ifconfig` on the Mavericks capture; architecture limits and pending comparisons are recorded per row.
2. Add and image-compare cross-view hidden-process checks for each supported OS; improve process-tree field and traversal parity.
3. Fill common absent Windows, Linux, and macOS plugins, then keep this table synchronized with each release baseline.
4. Continue mapping and implementing Volatility 2.6.1 plugins separately; matching Volatility 3 functionality does not prove legacy parity.
