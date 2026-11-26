use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size,
};
use crate::linux_processes::{
    LinuxProfile, LinuxTask, TaskLayout, attribute_text, is_kernel_pointer,
};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxCredentials {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub euid: Option<u32>,
    pub egid: Option<u32>,
    pub suid: Option<u32>,
    pub sgid: Option<u32>,
    pub fsuid: Option<u32>,
    pub fsgid: Option<u32>,
    pub cap_inheritable: Option<LinuxCapabilitySet>,
    pub cap_permitted: Option<LinuxCapabilitySet>,
    pub cap_effective: Option<LinuxCapabilitySet>,
    pub cap_bounding: Option<LinuxCapabilitySet>,
    pub cap_ambient: Option<LinuxCapabilitySet>,
    pub source: &'static str,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxCapabilitySet {
    pub raw: String,
    pub names: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxCredentialLayout {
    source: &'static str,
    task_size: usize,
    pointer_width: usize,
    credential_pointer: Option<usize>,
    real_credential_pointer: Option<usize>,
    credential_size: usize,
    fields: [Option<usize>; 8],
    capability_fields: [Option<(usize, usize)>; 5],
}

impl LinuxCredentialLayout {
    pub(crate) fn parse(profile: &LinuxProfile, task: &TaskLayout) -> Option<Self> {
        let offset = |structure: &str, member: &str| {
            profile
                .isf
                .as_ref()
                .and_then(|isf| isf_member_offset(isf, structure, member))
                .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
        };
        let names = [
            "uid", "gid", "euid", "egid", "suid", "sgid", "fsuid", "fsgid",
        ];
        let credential_pointer = offset("task_struct", "cred");
        let real_credential_pointer = credential_pointer
            .map(|_| offset("task_struct", "real_cred").or(credential_pointer))
            .flatten();
        let (source, structure, credential_size) = if credential_pointer.is_some() {
            let size = profile
                .isf
                .as_ref()
                .and_then(|isf| isf_structure_size(isf, "cred"))
                .or_else(|| dwarf_structure_size(&profile.dwarf, "cred"))?;
            ("cred", "cred", size)
        } else {
            ("task_struct", "task_struct", task.size)
        };
        let fields = names.map(|name| offset(structure, name));
        let capability_names = [
            "cap_inheritable",
            "cap_permitted",
            "cap_effective",
            "cap_bset",
            "cap_ambient",
        ];
        let capability_fields = capability_names.map(|name| {
            let field_offset = offset(structure, name)?;
            let field_size = profile
                .isf
                .as_ref()
                .and_then(|isf| isf_member_type_size(isf, structure, name))
                .or_else(|| dwarf_member_type_size(&profile.dwarf, structure, name))?;
            (matches!(field_size, 4 | 8)
                && field_offset
                    .checked_add(field_size)
                    .is_some_and(|end| end <= credential_size))
            .then_some((field_offset, field_size))
        });
        if fields[0].is_none()
            || fields[1].is_none()
            || fields
                .iter()
                .flatten()
                .any(|field| field.checked_add(4).is_none_or(|end| end > credential_size))
            || credential_pointer.is_some_and(|pointer| {
                pointer
                    .checked_add(task.pointer_width)
                    .is_none_or(|end| end > task.size)
            })
            || real_credential_pointer.is_some_and(|pointer| {
                pointer
                    .checked_add(task.pointer_width)
                    .is_none_or(|end| end > task.size)
            })
        {
            return None;
        }
        Some(Self {
            source,
            task_size: task.size,
            pointer_width: task.pointer_width,
            credential_pointer,
            real_credential_pointer,
            credential_size,
            fields,
            capability_fields,
        })
    }
}

pub(crate) fn read_linux_credentials(
    image: &MemoryImage,
    task: &LinuxTask,
    layout: &LinuxCredentialLayout,
    direct_map_base: Option<u64>,
    kernel_release: &str,
) -> Option<LinuxCredentials> {
    let task_bytes = image
        .read_file_range(task.file_offset, layout.task_size)
        .ok()?;
    let bytes = if let Some(pointer_offset) = layout.credential_pointer {
        let pointer = read_pointer(task_bytes, pointer_offset, layout.pointer_width)?;
        if !is_kernel_pointer(pointer, layout.pointer_width) {
            return None;
        }
        let physical = pointer.checked_sub(direct_map_base?)?;
        image
            .read_page_frame_range(physical, layout.credential_size)
            .ok()?
    } else {
        task_bytes.to_vec()
    };
    let capability_bytes = if let Some(pointer_offset) = layout.real_credential_pointer {
        read_pointer(task_bytes, pointer_offset, layout.pointer_width)
            .filter(|pointer| is_kernel_pointer(*pointer, layout.pointer_width))
            .and_then(|pointer| pointer.checked_sub(direct_map_base?))
            .and_then(|physical| {
                image
                    .read_page_frame_range(physical, layout.credential_size)
                    .ok()
            })
    } else {
        Some(bytes.clone())
    };
    let mut values = layout.fields.map(|offset| {
        offset.and_then(|offset| {
            let value = bytes.get(offset..offset.checked_add(4)?)?;
            Some(u32::from_le_bytes(value.try_into().ok()?))
        })
    });
    Some(LinuxCredentials {
        uid: values[0].take(),
        gid: values[1].take(),
        euid: values[2].take(),
        egid: values[3].take(),
        suid: values[4].take(),
        sgid: values[5].take(),
        fsuid: values[6].take(),
        fsgid: values[7].take(),
        cap_inheritable: capability_bytes.as_deref().and_then(|bytes| {
            read_capability(
                bytes,
                layout.capability_fields[0],
                Some(max_capability_bit(kernel_release)),
            )
        }),
        cap_permitted: capability_bytes.as_deref().and_then(|bytes| {
            read_capability(
                bytes,
                layout.capability_fields[1],
                Some(max_capability_bit(kernel_release)),
            )
        }),
        cap_effective: capability_bytes.as_deref().and_then(|bytes| {
            read_capability(
                bytes,
                layout.capability_fields[2],
                Some(max_capability_bit(kernel_release)),
            )
        }),
        cap_bounding: capability_bytes.as_deref().and_then(|bytes| {
            read_capability(
                bytes,
                layout.capability_fields[3],
                Some(max_capability_bit(kernel_release)),
            )
        }),
        cap_ambient: capability_bytes.as_deref().and_then(|bytes| {
            read_capability(
                bytes,
                layout.capability_fields[4],
                Some(max_capability_bit(kernel_release)),
            )
        }),
        source: layout.source,
    })
}

fn read_capability(
    bytes: &[u8],
    field: Option<(usize, usize)>,
    max_defined_bit: Option<u8>,
) -> Option<LinuxCapabilitySet> {
    let (offset, size) = field?;
    let raw = match size {
        4 => u64::from(u32::from_le_bytes(
            bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        )),
        8 => u64::from_le_bytes(bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?),
        _ => return None,
    };
    Some(LinuxCapabilitySet {
        raw: format!("0x{raw:016x}"),
        names: capability_names(raw, max_defined_bit),
    })
}

fn capability_names(mask: u64, max_defined_bit: Option<u8>) -> Vec<String> {
    const NAMES: [&str; 41] = [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_DAC_READ_SEARCH",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETPCAP",
        "CAP_LINUX_IMMUTABLE",
        "CAP_NET_BIND_SERVICE",
        "CAP_NET_BROADCAST",
        "CAP_NET_ADMIN",
        "CAP_NET_RAW",
        "CAP_IPC_LOCK",
        "CAP_IPC_OWNER",
        "CAP_SYS_MODULE",
        "CAP_SYS_RAWIO",
        "CAP_SYS_CHROOT",
        "CAP_SYS_PTRACE",
        "CAP_SYS_PACCT",
        "CAP_SYS_ADMIN",
        "CAP_SYS_BOOT",
        "CAP_SYS_NICE",
        "CAP_SYS_RESOURCE",
        "CAP_SYS_TIME",
        "CAP_SYS_TTY_CONFIG",
        "CAP_MKNOD",
        "CAP_LEASE",
        "CAP_AUDIT_WRITE",
        "CAP_AUDIT_CONTROL",
        "CAP_SETFCAP",
        "CAP_MAC_OVERRIDE",
        "CAP_MAC_ADMIN",
        "CAP_SYSLOG",
        "CAP_WAKE_ALARM",
        "CAP_BLOCK_SUSPEND",
        "CAP_AUDIT_READ",
        "CAP_PERFMON",
        "CAP_BPF",
        "CAP_CHECKPOINT_RESTORE",
    ];
    (0..64)
        .filter(|bit| mask & (1u64 << bit) != 0 && max_defined_bit.is_none_or(|max| *bit <= max))
        .map(|bit| {
            NAMES
                .get(bit as usize)
                .map_or_else(|| format!("CAP_UNKNOWN_{bit}"), |name| (*name).to_string())
        })
        .collect()
}

/// Highest capability bit defined by the kernel release. Raw masks are kept
/// intact; this limit only prevents reserved high bits from being mislabeled.
fn max_capability_bit(release: &str) -> u8 {
    let mut parts = release.split(['.', '-']);
    let parsed = (|| {
        Some((
            parts.next()?.parse::<u32>().ok()?,
            parts.next()?.parse::<u32>().ok()?,
            parts.next()?.parse::<u32>().ok()?,
        ))
    })();
    let Some((major, minor, patch)) = parsed else {
        return 31;
    };
    let at_least = |target: (u32, u32, u32)| (major, minor, patch) >= target;
    if at_least((5, 9, 0)) {
        40
    } else if at_least((5, 8, 0)) {
        39
    } else if at_least((3, 16, 0)) {
        37
    } else if at_least((3, 5, 0)) {
        36
    } else if at_least((3, 0, 0)) {
        35
    } else if at_least((2, 6, 37)) {
        34
    } else if at_least((2, 6, 25)) {
        33
    } else {
        31
    }
}

fn dwarf_member_type_size(dwarf: &str, structure: &str, member: &str) -> Option<usize> {
    let lines = dwarf.lines().collect::<Vec<_>>();
    let structure_line = lines.iter().position(|line| {
        line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && attribute_text(line, "DW_AT_name") == Some(structure)
    })?;
    let depth = lines[structure_line]
        .strip_prefix('<')?
        .split_once('>')?
        .0
        .parse::<usize>()
        .ok()?;
    for line in &lines[structure_line + 1..] {
        let line_depth = line
            .strip_prefix('<')?
            .split_once('>')?
            .0
            .parse::<usize>()
            .ok()?;
        if line_depth <= depth {
            break;
        }
        if line.contains("DW_TAG_member") && attribute_text(line, "DW_AT_name") == Some(member) {
            let type_id = crate::linux_processes::type_reference(line, "DW_AT_type")?;
            return dwarf_die_size(&lines, type_id, 0);
        }
    }
    None
}

fn dwarf_die_size(lines: &[&str], type_id: usize, depth: usize) -> Option<usize> {
    if depth > 8 {
        return None;
    }
    let wanted = format!("0x{type_id:x}");
    let start = lines
        .iter()
        .position(|line| crate::linux_processes::die_identifier(line) == Some(wanted.as_str()))?;
    let die = lines[start];
    if let Some(size) = crate::linux_processes::attribute_usize(die, "DW_AT_byte_size") {
        return Some(size);
    }
    if die.contains("DW_TAG_array_type") {
        let die_depth = die
            .strip_prefix('<')?
            .split_once('>')?
            .0
            .parse::<usize>()
            .ok()?;
        let mut count = 1usize;
        for line in &lines[start + 1..] {
            let line_depth = line
                .strip_prefix('<')?
                .split_once('>')?
                .0
                .parse::<usize>()
                .ok()?;
            if line_depth <= die_depth {
                break;
            }
            if line.contains("DW_TAG_subrange_type") {
                let dimension = crate::linux_processes::attribute_usize(line, "DW_AT_count")
                    .or_else(|| {
                        let upper =
                            crate::linux_processes::attribute_usize(line, "DW_AT_upper_bound")?;
                        let lower =
                            crate::linux_processes::attribute_usize(line, "DW_AT_lower_bound")
                                .unwrap_or(0);
                        upper.checked_sub(lower)?.checked_add(1)
                    })?;
                count = count.checked_mul(dimension)?;
            }
        }
        let element_type = crate::linux_processes::type_reference(die, "DW_AT_type")?;
        return count.checked_mul(dwarf_die_size(lines, element_type, depth + 1)?);
    }
    let referenced_type = crate::linux_processes::type_reference(die, "DW_AT_type")?;
    dwarf_die_size(lines, referenced_type, depth + 1)
}

fn isf_member_type_size(isf: &serde_json::Value, structure: &str, member: &str) -> Option<usize> {
    let field = isf.pointer(&format!("/user_types/{structure}/fields/{member}"))?;
    isf_type_size(isf, field.get("type")?, 0)
}

fn isf_type_size(
    isf: &serde_json::Value,
    field_type: &serde_json::Value,
    depth: usize,
) -> Option<usize> {
    if depth > 8 {
        return None;
    }
    match field_type.get("kind")?.as_str()? {
        "array" => {
            let count = usize::try_from(field_type.get("count")?.as_u64()?).ok()?;
            count.checked_mul(isf_type_size(isf, field_type.get("subtype")?, depth + 1)?)
        }
        "base" => {
            let name = field_type.get("name")?.as_str()?;
            isf.pointer(&format!("/base_types/{name}/size"))?
                .as_u64()?
                .try_into()
                .ok()
        }
        "struct" | "union" => {
            let name = field_type.get("name")?.as_str()?;
            isf_structure_size(isf, name)
        }
        _ => None,
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(file_offset: u64) -> LinuxTask {
        LinuxTask {
            file_offset,
            physical_address: Some(file_offset),
            pid: 7,
            tgid: 7,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            parent_pid: Some(1),
            comm: "worker".into(),
            credentials: None,
            credentials_status: "not_attempted",
            validation: "structure_validated",
            real_parent_pointer: 0,
            task_links: [0, 0],
            kernel_virtual_address: None,
            active_list_member: Some(true),
            thread_group_member: None,
        }
    }

    #[test]
    fn reads_legacy_credentials_from_direct_task_fields() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linux.raw");
        let mut image_bytes = vec![0; 0x2000];
        let values = [1000u32, 100, 1001, 101, 1002, 102, 1003, 103];
        let fields = [0, 4, 8, 12, 16, 20, 24, 28];
        for (offset, value) in fields.into_iter().zip(values) {
            image_bytes[0x100 + offset..0x104 + offset].copy_from_slice(&value.to_le_bytes());
        }
        std::fs::write(&path, image_bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();
        let layout = LinuxCredentialLayout {
            source: "task_struct",
            task_size: 64,
            pointer_width: 4,
            credential_pointer: None,
            real_credential_pointer: None,
            credential_size: 64,
            fields: fields.map(Some),
            capability_fields: [None; 5],
        };

        let credentials =
            read_linux_credentials(&image, &task(0x100), &layout, None, "6.5.0").unwrap();
        assert_eq!(credentials.uid, Some(1000));
        assert_eq!(credentials.gid, Some(100));
        assert_eq!(credentials.euid, Some(1001));
        assert_eq!(credentials.fsgid, Some(103));
        assert_eq!(credentials.source, "task_struct");
    }

    #[test]
    fn reads_modern_credentials_through_the_kernel_direct_map() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linux.raw");
        let mut image_bytes = vec![0; 0x4000];
        let direct_map = 0xffff_8880_0000_0000u64;
        image_bytes[0x100 + 16..0x100 + 24].copy_from_slice(&(direct_map + 0x2000).to_le_bytes());
        let values = [0u32, 0, 0, 0, 0, 0, 0, 0];
        let fields = [0, 4, 8, 12, 16, 20, 24, 28];
        for (offset, value) in fields.into_iter().zip(values) {
            image_bytes[0x2000 + offset..0x2004 + offset].copy_from_slice(&value.to_le_bytes());
        }
        std::fs::write(&path, image_bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();
        let layout = LinuxCredentialLayout {
            source: "cred",
            task_size: 64,
            pointer_width: 8,
            credential_pointer: Some(16),
            real_credential_pointer: None,
            credential_size: 32,
            fields: fields.map(Some),
            capability_fields: [None; 5],
        };

        let credentials =
            read_linux_credentials(&image, &task(0x100), &layout, Some(direct_map), "6.5.0")
                .unwrap();
        assert_eq!(credentials.uid, Some(0));
        assert_eq!(credentials.gid, Some(0));
        assert_eq!(credentials.source, "cred");
    }

    #[test]
    fn decodes_capability_sets_and_bounds_reads_by_profiled_width() {
        let mask =
            (1u64 << 0) | (1u64 << 21) | (1u64 << 38) | (1u64 << 39) | (1u64 << 40) | (1u64 << 55);
        let mut bytes = vec![0; 16];
        bytes[4..12].copy_from_slice(&mask.to_le_bytes());
        let set = read_capability(&bytes, Some((4, 8)), None).unwrap();
        assert_eq!(set.raw, format!("0x{mask:016x}"));
        assert_eq!(
            set.names,
            [
                "CAP_CHOWN",
                "CAP_SYS_ADMIN",
                "CAP_PERFMON",
                "CAP_BPF",
                "CAP_CHECKPOINT_RESTORE",
                "CAP_UNKNOWN_55",
            ]
        );
        assert_eq!(read_capability(&bytes, Some((12, 8)), None), None);
        assert_eq!(read_capability(&bytes, Some((0, 2)), None), None);
    }

    #[test]
    fn derives_array_capability_width_from_dwarf_type_metadata() {
        let dwarf = "<1><0x1><DW_TAG_structure_type> DW_AT_name<cred> DW_AT_byte_size<16>\n<2><0x2><DW_TAG_member> DW_AT_name<cap_effective> DW_AT_type<<0x3>> DW_AT_data_member_location<8>\n<1><0x3><DW_TAG_array_type> DW_AT_type<<0x4>>\n<2><0x5><DW_TAG_subrange_type> DW_AT_upper_bound<1>\n<1><0x4><DW_TAG_base_type> DW_AT_name<unsigned int> DW_AT_byte_size<4>";
        assert_eq!(
            dwarf_member_type_size(dwarf, "cred", "cap_effective"),
            Some(8)
        );
        assert_eq!(dwarf_member_offset(dwarf, "cred", "cap_effective"), Some(8));
    }

    #[test]
    fn derives_array_capability_width_from_isf_metadata() {
        let isf = serde_json::json!({
            "base_types": {"unsigned int": {"kind": "int", "size": 4}},
            "user_types": {
                "cred": {
                    "size": 16,
                    "fields": {
                        "cap_effective": {
                            "offset": 8,
                            "type": {
                                "kind": "array",
                                "count": 2,
                                "subtype": {"kind": "base", "name": "unsigned int"}
                            }
                        }
                    }
                }
            }
        });
        assert_eq!(isf_member_offset(&isf, "cred", "cap_effective"), Some(8));
        assert_eq!(isf_member_type_size(&isf, "cred", "cap_effective"), Some(8));
    }

    #[test]
    fn decodes_single_word_legacy_capability_masks() {
        let set = read_capability(&0x8000_0001u32.to_le_bytes(), Some((0, 4)), None).unwrap();
        assert_eq!(set.raw, "0x0000000080000001");
        assert_eq!(set.names, ["CAP_CHOWN", "CAP_SETFCAP"]);
    }

    #[test]
    fn capability_names_follow_kernel_release_and_preserve_the_raw_mask() {
        assert_eq!(max_capability_bit("2.6.26-2-686"), 33);
        assert_eq!(max_capability_bit("6.5.0-41-generic"), 40);
        let bytes = [0xff; 8];
        let old =
            read_capability(&bytes, Some((0, 8)), Some(max_capability_bit("2.6.26"))).unwrap();
        assert_eq!(old.raw, "0xffffffffffffffff");
        assert_eq!(old.names.last().map(String::as_str), Some("CAP_MAC_ADMIN"));
        assert!(!old.names.iter().any(|name| name == "CAP_SYSLOG"));
        assert!(
            !old.names
                .iter()
                .any(|name| name.starts_with("CAP_UNKNOWN_"))
        );

        let modern =
            read_capability(&bytes, Some((0, 8)), Some(max_capability_bit("6.5.0"))).unwrap();
        assert_eq!(
            modern.names.last().map(String::as_str),
            Some("CAP_CHECKPOINT_RESTORE")
        );
    }
}
