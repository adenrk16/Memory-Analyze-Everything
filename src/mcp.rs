use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

use crate::analysis::analyze_image;
use crate::extractors::registry;
use crate::file_artifacts::{export_file_artifact, scan_file_artifacts};
use crate::image::{MemoryImage, inspect_image};
use crate::linux_banner::extract_linux_banners;
use crate::linux_bash_history::{scan_linux_bash_hash, scan_linux_bash_history};
use crate::linux_boottime::scan_linux_boottime;
use crate::linux_check_afinfo::scan_linux_check_afinfo_with_tasks;
use crate::linux_check_creds::scan_linux_check_credentials;
use crate::linux_check_idt::scan_linux_check_idt_with_tasks;
use crate::linux_check_syscall::scan_linux_check_syscall_with_tasks;
use crate::linux_dmesg::scan_linux_dmesg;
use crate::linux_elfs::scan_linux_elfs;
use crate::linux_file_descriptors::scan_linux_file_descriptors;
use crate::linux_find_file::scan_linux_find_files;
use crate::linux_hidden_modules::scan_linux_hidden_modules;
use crate::linux_iomem::scan_linux_iomem;
use crate::linux_kallsyms::scan_linux_kallsyms;
use crate::linux_keyboard_notifiers::scan_linux_keyboard_notifiers;
use crate::linux_kthreads::scan_linux_kthreads;
use crate::linux_malfind::scan_linux_malfind;
use crate::linux_memory_regions::{
    scan_linux_library_list, scan_linux_memory_regions, scan_linux_vma_regex,
};
use crate::linux_modules::scan_linux_modules;
use crate::linux_network::{scan_linux_tcp, scan_linux_udp};
use crate::linux_network_interfaces::scan_linux_network_interfaces;
use crate::linux_page_cache::{export_linux_page_cache, scan_linux_page_cache};
use crate::linux_pidhashtable::scan_linux_pidhashtable;
use crate::linux_process_memory::scan_linux_process_memory;
use crate::linux_processes::scan_linux_processes;
use crate::linux_ptrace::scan_linux_ptrace;
use crate::linux_unix_sockets::scan_linux_unix_sockets_with_descriptors;
use crate::linux_vmcoreinfo::scan_linux_vmcoreinfo;
use crate::macos_dmesg::scan_macos_dmesg;
use crate::macos_dyld_maps::scan_macos_dyld_maps;
use crate::macos_ifconfig::scan_macos_ifconfig;
use crate::macos_memory_regions::scan_macos_memory_regions;
use crate::macos_network::scan_macos_network;
use crate::macos_process_arguments::scan_macos_process_arguments;
use crate::macos_process_environment::scan_macos_process_environment;
use crate::macos_processes::scan_macos_processes;
use crate::process_tree::{
    scan_linux_process_tree, scan_macos_process_tree, scan_windows_process_tree,
};
use crate::regex_scan::regex_scan_image;
use crate::search::{SearchEncoding, search_image};
use crate::strings::extract_image_strings;
use crate::windows_atoms::scan_windows_atoms;
use crate::windows_auditpol::scan_windows_auditpol;
use crate::windows_command_history::scan_windows_command_history;
use crate::windows_command_lines::scan_windows_command_lines;
use crate::windows_consoles::scan_windows_consoles;
use crate::windows_driver_objects::scan_windows_driver_objects;
use crate::windows_envars::scan_windows_envars;
use crate::windows_files::scan_windows_files;
use crate::windows_handles::scan_windows_handles;
use crate::windows_iehistory::scan_windows_iehistory;
use crate::windows_kernel_modules::scan_windows_kernel_modules;
use crate::windows_malfind::scan_windows_malfind;
use crate::windows_memory_regions::scan_windows_memory_regions;
use crate::windows_modules::scan_windows_modules;
use crate::windows_mutants::scan_windows_mutants;
use crate::windows_network::scan_windows_network;
use crate::windows_privileges::scan_windows_privileges;
use crate::windows_processes::{scan_windows_processes, scan_windows_processes_with_pdb};
use crate::windows_registry::scan_windows_registry;
use crate::windows_registry_hives::scan_windows_registry_hives;
use crate::windows_services::scan_windows_services;
use crate::windows_shellbags::scan_windows_shellbags;
use crate::windows_shimcache::scan_windows_shimcache;
use crate::windows_shutdown_time::scan_windows_shutdown_time;
use crate::windows_sids::scan_windows_sids;
use crate::windows_threads::scan_windows_threads;
use crate::windows_userassist::scan_windows_userassist;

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
            "mae_linux_banner",
            "Recover Linux kernel version banners without symbols. Returns file offsets and a complete-scan status.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000,"default":20}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_processes",
            "Scan supported Windows 7/XP layouts, or automatically retrieve and verify the kernel PDB for an unsupported Windows image. PDB-derived AMD64 offsets support EPROCESS candidate scanning and a reciprocal active-list walk when PsActiveProcessHead, the kernel base, and System page tables validate; a crash-dump KDBG is used when present, while raw images can resolve the base from the matching in-memory PE CodeView identity. Remaining candidates are marked nonmembers only after complete closure. An optional PID returns only that candidate after the full scan; candidate_count preserves the unfiltered total.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pdb_path":{"type":"string","description":"Optional local PDB; it is used only after CodeView identity verification"},"pid":{"type":"integer","minimum":0,"description":"Optional PID filter applied after scanning all candidates"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_command_lines",
            "Recover command lines for supported Windows processes by translating their PEB virtual addresses through each process page table. Returns file offsets, command-line buffers, and per-process availability details.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_envars",
            "Recover Unicode environment variables for supported Windows processes through their PEBs and page tables. Returns process identifiers, environment-block addresses, variable names and values, per-process completion status, and explicit limits. XP flat VMware reads are disclosed as a hypothesis.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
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
            "mae_windows_shellbags",
            "Recover Windows Shellbag file and folder records from standard NTUSER.DAT and UsrClass.dat Shell/ShellNoRoam registry trees. Supports Windows XP SP3 x86, Windows 7 SP1 x64, and the PDB-derived Windows 11 24H2 build 26100 path. Returns paths, short and Unicode names, file attributes, DOS timestamps, registry hive/key evidence, result bounds, and limitations. Folder-navigation records do not prove file execution or successful access.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_iehistory",
            "Recover resident Internet Explorer URL cache records from Windows 7 SP1 x64 or XP SP3 x86 process memory. Returns process IDs, URLs, cache filenames, FILETIME values, record addresses, source offsets, bounded response previews, and limitations. URL cache records may be stale and do not prove a user viewed the content.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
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
            "Enumerate user-mode modules from Windows 7/XP fixed PEB loader layouts or an AMD64 layout derived from the matching kernel PDB. Returns module bases, sizes, names, and per-process list validation details; it does not report kernel drivers or manually mapped/unlinked modules.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_kernel_modules",
            "Enumerate linked Windows kernel drivers using a matching AMD64 kernel PDB or supported Windows 7/XP layouts. The PDB-derived path is validated on Windows 10 build 19041 and Windows 11 build 26100. It validates KDBG and traverses PsLoadedModuleList with reciprocal-link and image-metadata checks. Returns driver bases, sizes, names, mapped offsets, list completeness, and limitations; XP may disclose a flat VMware page-frame hypothesis, and unlinked or unloaded modules are outside this check.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":16384,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_driver_objects",
            "Scan Windows 7 SP1 x64, XP SP3 x86, or the validated PDB-derived Windows 10 build 19041 and Windows 11 24H2 build 26100 paths for protected Driv-tag allocations containing validated Driver objects. Returns object offsets, start/size fields, names when available, pool metadata, and explicit limits; pool candidates may be stale and do not prove current loaded-driver membership.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_handles",
            "Enumerate Windows process handle tables using matching AMD64 PDB layouts or supported Windows 7/XP layouts. Raw images resolve object-type metadata from the PDB-validated kernel base; crash dumps use KDBG. Returns process ID, handle value, access mask, decoded object type, object address, optional object-header name, FILE_OBJECT path, registry-key path when the matching PDB exposes KCB/name fields, and per-process table status. Unresolved records and unsupported fields remain explicit.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_files",
            "Scan Windows 7 SP1 x64, XP SP3 x86, or PDB-derived AMD64 paths validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100 for protected File-tag allocations containing FILE_OBJECT candidates. Returns source offsets, pointer/handle counts, access flags, file names when readable, pool metadata, page-frame source, and explicit limits; pool candidates may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_threads",
            "Recover Windows threads from matching AMD64 PDB-derived active EPROCESS thread lists on validated Windows 10 builds 17134 and 19041 and Windows 11 build 26100, or scan protected Thre-tag pool allocations on Windows 7 SP1 x64 and XP SP3 x86. Returns PID/TID, separate StartAddress and Win32StartAddress values when available, times, source offsets, process-list PID, CID/list agreement, reciprocal-link status or pool metadata, and limitations. PDB results preserve forward-reachable entries after malformed backlinks or CIDs and mark the process list incomplete; pool candidates may be stale or freed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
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
            "mae_windows_registry",
            "Read registry keys on Windows 7 SP1 x64, XP SP3 x86, or AMD64 builds with a matching kernel PDB; PDB-derived cell traversal is validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100. Returns subkeys and named values with registry types, decoded common data, raw hex, last-write FILETIME, hive offsets, per-list status, and page-frame source. Optionally filters hive names and traverses descendants to a bounded max_depth (0 returns only the requested key). Version 5 big-data chains up to 64 KiB are reconstructed with length checks; missing cells, malformed chains, result limits, and depth limits are disclosed.",
            json!({"type":"object","properties":{"path":{"type":"string"},"hive_name":{"type":"string","description":"Optional case-insensitive substring of the recovered hive name"},"key_path":{"type":"string","description":"Optional path relative to the hive root, for example Microsoft\\Windows NT\\CurrentVersion"},"max_depth":{"type":"integer","minimum":0,"maximum":32,"default":0,"description":"Descendant levels to include below the requested key; 0 returns only that key"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_services",
            "Scan services.exe memory on Windows 7 SP1 x64, XP SP3 x86, or the validated PDB-derived Windows 10 build 19041 and Windows 11 24H2 build 26100 paths for service records, and read service settings from the SYSTEM hive's selected ControlSet when available. Returns SCM state/PID/binary paths plus registry DisplayName, ImagePath, ServiceDll, ObjectName, start/type values, active control set, and separate registry coverage status. Missing or unreadable SYSTEM hives do not remove SCM records.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_auditpol",
            "Decode Windows audit policy settings from SECURITY\\Policy\\PolAdtEv on Windows 7 SP1 x64 or XP SP3 x86. Returns each audit category, success/failure mode, raw policy bytes, registry cell evidence, policy status, and broader registry scan status. Configured auditing does not prove that events were generated or retained.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_privileges",
            "Recover process primary-token privileges from a matching AMD64 kernel PDB. Returns each named privilege LUID and its Present, Enabled, and EnabledByDefault state, plus process/token addresses, source offset, active-list membership, and per-process partial diagnostics. Optionally filter by PID; token state does not establish thread-effective state or prove a privilege was exercised.",
            json!({"type":"object","properties":{"path":{"type":"string","description":"Absolute path to a memory image"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_sids",
            "Recover process primary-token user and group SIDs from a matching AMD64 kernel PDB. Returns canonical SID strings, recognized well-known/domain RID names, SOFTWARE ProfileList user names when available, profile-name lookup status, raw group attributes and decoded flags, token/process addresses, token-reference source and file offset, active-list membership, per-process diagnostics, and result limits. If a candidate has no recovered EPROCESS virtual address, its validated candidate file offset can supply the token fast reference. Custom service/group names may remain unresolved; thread impersonation tokens may differ from the process primary token.",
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
            "mae_windows_memory_regions",
            "Walk Windows 7/XP fixed VAD layouts or AMD64 VAD layouts derived from the matching kernel PDB. Returns virtual ranges, protection/commit data, mapped file names when readable, and per-process tree validation. VAD metadata does not establish that every region page is resident in the capture.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_malfind",
            "Scan Windows 7/XP fixed process VAD layouts or AMD64 VAD layouts derived from the matching kernel PDB for Volatility-style executable-and-writable regions. Returns process/VAD addresses, protection, private/committed metadata, a bounded 64-byte sample, possible wiped-PE-header evidence, page-frame source, and incomplete checks. This heuristic flags investigation candidates and does not prove malicious injection.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_network",
            "Scan Windows 7 SP1 x64 pools, Windows XP SP3 x86 legacy TCPT/TCPA pools, or the validated Windows 11 24H2 build 26100 TCP/IP pool path for TCP/UDP endpoints. Returns endpoints, ports, connection states when available, owner PID/name, pool offsets, and scan limits. Supported XP rows are checked against active tcpip.sys tables; unresolved checks report diagnostics, and any pool row may be stale.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional owner process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":5000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_processes",
            "Recover Linux task_struct candidates using exact-release symbols, plus a process_groups view grouped by TGID with recovered leaders, thread IDs, and active-list counts. Includes raw UID/GID and real/effective/saved/filesystem IDs plus profile-sized inheritable, permitted, effective, bounding, and ambient capability sets when available; capability names are decoded from their raw masks. Also returns parent PIDs and kernel virtual addresses from supported x86/x86_64 init_task.tasks walks; partial scans preserve validated entries and mark other membership unknown.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}} ,"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_iomem",
            "Recover Linux kernel I/O resource ranges similar to /proc/iomem using the exact-release profile and relocated iomem_resource symbol. Returns the resource hierarchy, start/end addresses, profile source, and bounded cycle/read diagnostics. Requires a supported x86_64 kernel page-table path.",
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
            "Recover Linux task candidates with task_struct.mm == NULL and, when the exact profile provides the fields, their kthread.threadfn handler addresses. Returns active-list membership and read diagnostics. Currently x86_64 ISF only; module and symbol names are not resolved and image comparison with Volatility is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_kallsyms",
            "Enumerate Linux core kernel symbols by expanding the exact-release kallsyms compressed names and address tables. Returns bounded symbol names, types, addresses, sizes, and export flags. Module, BPF, and ftrace symbols are not yet included; x86_64 ISFs only, with image comparison pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_vmcoreinfo",
            "Scan image bytes for VMCOREINFO ELF notes, validate the note header and OSRELEASE tag, and return parsed key/value entries with file offsets. Output offsets are file offsets and do not match Volatility's translated-layer offsets for every image format.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_entries":{"type":"integer","minimum":1,"maximum":1000000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_elfs",
            "Find Linux process VMAs whose start addresses contain a valid 16-byte ELF identification header. Returns PID, process name, VMA bounds, and mapped path where recovered. Does not dump ELF bytes or validate program headers; exact profile/page-table support and image comparison are pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_regex_scan",
            "Scan mapped image bytes using Rust byte-regex syntax. Returns match offsets, physical addresses when known, full match length, UTF-8-lossy text, and bounded hex context. Look-around and backreferences are not supported, and matches cannot cross memory-region boundaries.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pattern":{"type":"string"},"max_size":{"type":"integer","minimum":1,"maximum":1048576,"default":128,"description":"Maximum returned bytes per match"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","pattern"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_vmaregexscan",
            "Scan Linux process VMAs through recovered x86/x86_64 user page tables using Rust byte-regex syntax. Returns process IDs, virtual match addresses, bounded context, and per-process scan diagnostics. Look-around and backreferences are unsupported; VMAs larger than 64 MiB are marked incomplete.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pattern":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_size":{"type":"integer","minimum":1,"maximum":1048576,"default":128},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path","pattern"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_library_list",
            "Recover Linux loader-reported libraries by parsing ELF program headers, finding DT_PLTGOT, and walking the process link_map chain through user page tables. Returns PID, load address, link-map address, and path. The loader chain may be incomplete when user pages are absent; output has not yet been image-compared with Volatility.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_ptrace",
            "Inspect active Linux tasks for ptrace relationships using task_struct.ptrace, parent, ptraced, and ptrace_entry fields from the exact profile. Returns tracer and tracee TIDs, raw flags, and diagnostics. Requires a complete active-task walk for complete coverage; image comparison with Volatility is pending.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pidhashtable",
            "Enumerate tasks from the XArray-backed IDR in init_pid_ns and report task offsets, PID/TID, parent PID, comm, and active-list membership. Currently requires a profile-described XArray IDR; legacy pid_hash and radix-tree IDR layouts and nested PID namespaces are not covered.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_creds",
            "Group active Linux tasks that share the same credential object using exact-profile task_struct.cred and cred layouts. Shared credentials can be normal for threads or deliberately shared processes; the result is not by itself evidence of compromise.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_malfind",
            "Find active Linux process mappings flagged by Volatility's RWX, anonymous RX, or executable dirty-page checks. Returns mapping bounds, evidence type, and up to 64 bytes of hex preview. Incomplete page-table or VMA reads remain explicit; disassembly and region dumping are not implemented.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_idt",
            "Read the Linux IDT's first 20 exception gates plus vector 128, decode handler addresses, and resolve exact matches against core kernel symbols. Currently supports x86_64; unresolved handlers are not by themselves proof of hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_syscall",
            "Read Linux sys_call_table and optional ia32_sys_call_table, infer bounded table lengths from exact-profile metadata and neighboring symbols, then resolve exact core kernel symbol matches. Currently supports x86_64; unresolved entries do not by themselves prove hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_check_afinfo",
            "Check initialized members of modern Linux network seq_operations globals against exact core kernel symbol addresses. Currently supports x86_64 and newer layouts; unresolved pointers are leads for review, not proof of hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_hidden_modules",
            "List validated Linux module structure candidates that are absent from the active modules list. Returns module names, memory bounds, validation, and membership evidence. Stale structures can remain in a memory image, so candidates are review leads rather than proof of a loaded hidden module.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_keyboard_notifiers",
            "Walk the x86_64 Linux keyboard_notifier_list and report notifier addresses, callback addresses, and exact core kernel symbol matches. Unresolved callbacks can belong to modules and are not by themselves proof of hooking.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_processes",
            "Recover macOS process records by matching an installed or automatically downloaded, hash-verified kernel ISF to the exact in-image Darwin banner, validating the kernel version and captured BootPML4/IdlePML4 roots, then walking the profile-described allproc list. The validated initial path covers Mavericks 10.9.3 x64; unavailable symbols, incomplete list reads, and result bounds are disclosed. Other macOS releases and additional kernel artifacts are not yet corpus-validated.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_pstree",
            "Render recovered Linux process leaders as a bounded parent/child tree. Reports candidate offsets, active-list membership, duplicate or missing PID relationships, cycles, and source scan status; unknown parents are shown as roots with diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_windows_pstree",
            "Render recovered Windows EPROCESS candidates as a bounded parent/child tree. Reports candidate offsets, active-list membership, duplicate or missing PID relationships, cycles, selected layout, and source scan status; unresolved entries remain visible with diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_pstree",
            "Render macOS allproc records as a bounded parent/child tree. Reports kernel addresses, duplicate or missing PID relationships, cycles, symbol source, and source list status; unresolved entries remain visible with diagnostics.",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_process_arguments",
            "Recover macOS process argument strings from user-space x86_64 pages through each active process's task.map.pmap page-table root. ISF fields and the TASK_MAP_64BIT enum are profile-derived, strings and counts are bounded, and missing or unsupported user pages are marked unavailable. Validated on the Mavericks 10.9.3 x64 corpus; process candidates outside allproc are not included.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_process_environment",
            "Recover initial macOS process environment strings from bounded user-stack memory through profile-described x86_64 task page tables. Variables are reported by name/value; missing pages remain unavailable. This does not scan runtime changes or shell-specific variable tables and is validated on Mavericks 10.9.3 x64.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_memory_regions",
            "Enumerate profile-described macOS vm_map entries for active processes, including address bounds, size, current and maximum protections, object offsets, sharing, and sub-map flags. Accepts an optional PID filter and bounded process count. Inconsistent links and entry counts remain incomplete; mappings do not imply that every page is resident. Validated on Mavericks 10.9.3 x64.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_dyld_maps",
            "Recover loader-reported macOS images from each process's dyld_all_image_infos and image-info array through profile-selected x86_64 process page tables. Returns load addresses, user-space path strings, declared image counts, per-process read status, PID filtering, and result bounds. Image metadata does not prove that pages are resident or that an image remains executable; validated on Mavericks 10.9.3 x64.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional active process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_macos_network",
            "Recover global TCP, UDP, and raw IPv4/IPv6 PCB records from the exact-banner macOS kernel ISF. Returns endpoints, ports, TCP states, and bounded diagnostics. Kernel PCB records do not identify owning processes and may be stale; validated on Mavericks 10.9.3 x64.",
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
            "mae_linux_bash_history",
            "Recover Linux Bash command history from supported process heaps using exact-profile process page tables. Returns commands, Unix timestamps, process virtual addresses, per-process unreadable-page counts, bounds, and limitations. History records may be stale and do not prove that a command completed successfully.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":1,"description":"Optional recovered Bash process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_bash_hash",
            "Recover Linux Bash command-to-executable hash-table entries from supported process heaps using exact-profile process page tables. Returns command names, executable paths, hit counts, process addresses, unreadable-page counts, and scan limitations. Hash entries describe remembered command resolution, not successful execution.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":1,"description":"Optional recovered Bash process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":1000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_dmesg",
            "Recover Linux kernel printk messages with an exact-release profile and validated symbol-to-physical mappings. Returns buffer addresses, format, byte and message counts, text, checks, and limitations. Modern printk rings are decoded when profile metadata and runtime mappings validate; this path is validated on Ubuntu 6.5 x86_64. Only finalized records can be recovered, so unavailable or overwritten records remain missing.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_memory_regions",
            "Walk supported Linux mm_struct.mmap linked lists or x86_64 maple trees and return process virtual-memory ranges, permissions, file offsets, optional paths reconstructed through dentry and mount chains when profile metadata is available, and traversal status. Accepts an optional PID filter. Unknown maple node layouts and page residency are not covered.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
        ),
        tool(
            "mae_linux_file_descriptors",
            "Enumerate open file descriptors for Linux process leaders using exact-profile files_struct and fdtable layouts. Returns FD numbers, file object offsets, optional dentry paths, file flags/mode/position, inode numbers, and per-process traversal status. Accepts an optional PID filter.",
            json!({"type":"object","properties":{"path":{"type":"string"},"pid":{"type":"integer","minimum":0,"description":"Optional process ID filter"},"max_results":{"type":"integer","minimum":1,"maximum":100000,"default":10000}},"required":["path"],"additionalProperties":false}),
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
        "mae_windows_command_lines" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_command_lines(&image, pid, max_results)?)?
        }
        "mae_windows_envars" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_envars(&image, pid, max_results)?)?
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
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_iehistory(&image, max_results)?)?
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
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_modules(&image, pid, max_results)?)?
        }
        "mae_windows_kernel_modules" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 16_384) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_kernel_modules(&image, max_results)?)?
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
        "mae_windows_handles" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_handles(&image, pid, max_results)?)?
        }
        "mae_windows_files" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_files(&image, max_results)?)?
        }
        "mae_windows_threads" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_threads(&image, max_results)?)?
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
        "mae_windows_services" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_services(&image, max_results)?)?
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
        "mae_windows_atoms" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 1_000_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_atoms(&image, max_results)?)?
        }
        "mae_windows_memory_regions" => {
            let path = required_str(&args, "path")?;
            let pid = args.get("pid").and_then(Value::as_u64);
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(5000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_memory_regions(&image, pid, max_results)?)?
        }
        "mae_windows_malfind" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(1000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_malfind(&image, max_results)?)?
        }
        "mae_windows_network" => {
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
        "mae_linux_iomem" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_iomem(&image, max_results)?)?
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
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_kallsyms(&image, max_results)?)?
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
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_elfs(&image, pid, max_results)?)?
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
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_malfind(&image, &tasks, pid, max_results)?)?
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
        "mae_linux_check_afinfo" => {
            let path = required_str(&args, "path")?;
            let image = MemoryImage::open(path)?;
            let tasks = scan_linux_processes(&image, 100_000)?;
            serde_json::to_value(scan_linux_check_afinfo_with_tasks(&image, &tasks)?)?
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
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_linux_process_tree(&image, max_results)?)?
        }
        "mae_windows_pstree" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_windows_process_tree(&image, max_results)?)?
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
        "mae_macos_process_environment" => {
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
        "mae_macos_network" => {
            let path = required_str(&args, "path")?;
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1, 100_000) as usize;
            let image = MemoryImage::open(path)?;
            serde_json::to_value(scan_macos_network(&image, max_results, None)?)?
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
            serde_json::to_value(scan_linux_modules(&image, max_results)?)?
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
        assert!(names.contains(&"mae_search_memory"));
        assert!(names.contains(&"mae_windows_userassist"));
        assert!(names.contains(&"mae_windows_shimcache"));
        assert!(names.contains(&"mae_windows_shellbags"));
        assert!(names.contains(&"mae_windows_iehistory"));
        assert_eq!(names.len(), 57);
        assert!(names.contains(&"mae_macos_network"));
        assert!(names.contains(&"mae_linux_dmesg"));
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
        assert!(names.contains(&"mae_windows_memory_regions"));
        assert!(names.contains(&"mae_windows_malfind"));
        assert!(names.contains(&"mae_windows_network"));
        assert!(names.contains(&"mae_linux_processes"));
        assert!(names.contains(&"mae_macos_processes"));
        assert!(names.contains(&"mae_macos_process_arguments"));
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
        assert!(names.contains(&"mae_linux_bash_history"));
        assert!(names.contains(&"mae_linux_bash_hash"));
        assert!(names.contains(&"mae_linux_dmesg"));
        assert!(names.contains(&"mae_read_process_memory"));
        assert!(names.contains(&"mae_linux_memory_regions"));
        assert!(names.contains(&"mae_linux_file_descriptors"));
        assert!(names.contains(&"mae_linux_find_file"));
        assert!(names.contains(&"mae_linux_page_cache"));
        assert!(names.contains(&"mae_export_linux_cached_file"));
        let cache_export = tools
            .iter()
            .find(|tool| tool["name"] == "mae_export_linux_cached_file")
            .unwrap();
        assert_eq!(cache_export["annotations"]["readOnlyHint"], false);
        assert!(names.contains(&"mae_linux_modules"));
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
