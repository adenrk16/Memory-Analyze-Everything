use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use anyhow::{Context, Result, bail};
use des::Des;
use md5::{Digest, Md5};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::scan_windows_processes;
use crate::windows_registry::{
    WindowsRegistryKey, WindowsRegistryValue, extract_windows_registry_from_hives,
};
use crate::windows_registry_hives::extract_windows_registry_hives;

const MAX_USERS: usize = 100_000;
const EMPTY_LM_HASH: &str = "aad3b435b51404eeaad3b435b51404ee";
const EMPTY_NT_HASH: &str = "31d6cfe0d16ae931b73c59d7e0c089c0";
const QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
const DIGITS: &[u8] = b"0123456789012345678901234567890123456789\0";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsHashdumpEntry {
    pub username: String,
    pub rid: u32,
    pub lm_hash: String,
    pub nt_hash: String,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsHashdumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub process_scan_status: &'static str,
    pub hive_scan_status: &'static str,
    pub system_hive_status: &'static str,
    pub sam_hive_status: &'static str,
    pub bootkey_status: &'static str,
    pub sam_key_revision: Option<u8>,
    pub users_scanned: usize,
    pub entries: Vec<WindowsHashdumpEntry>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_hashdump(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsHashdumpResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_hashdump(image, &processes, &hives, max_results)
}

fn extract_windows_hashdump(
    image: &MemoryImage,
    processes: &crate::windows_processes::WindowsProcessResult,
    hives: &crate::windows_registry_hives::WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsHashdumpResult> {
    let max_results = max_results.clamp(1, MAX_USERS);
    let mut diagnostics = Vec::new();
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked_result(
            None,
            processes.status,
            hives.status,
            "Windows build context is unsupported.",
        ));
    };
    let system_select = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SYSTEM"),
        Some("Select"),
        16,
        0,
    )?;
    let current_control_set = system_select
        .keys
        .iter()
        .flat_map(|key| &key.values)
        .find(|value| value.name.eq_ignore_ascii_case("Current"))
        .and_then(value_bytes)
        .and_then(|bytes| {
            bytes
                .get(..4)
                .and_then(|value| <[u8; 4]>::try_from(value).ok())
        })
        .map(u32::from_le_bytes);
    let Some(current_control_set) = current_control_set.filter(|number| (1..=999).contains(number))
    else {
        return Ok(blocked_with_diagnostics(
            Some(layout),
            processes.status,
            hives.status,
            "SYSTEM\\Select\\Current was not recovered as a valid DWORD.",
            vec![format!("SYSTEM Select status is {}.", system_select.status)],
        ));
    };
    let lsa_path = format!("ControlSet{current_control_set:03}\\Control\\Lsa");
    let lsa = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SYSTEM"),
        Some(&lsa_path),
        128,
        1,
    )?;
    let bootkey = match derive_bootkey(&lsa.keys, &lsa_path) {
        Ok(key) => key,
        Err(error) => {
            return Ok(blocked_with_diagnostics(
                Some(layout),
                processes.status,
                hives.status,
                &format!("Could not reconstruct the SYSTEM boot key: {error:#}"),
                vec![format!("SYSTEM LSA registry status is {}.", lsa.status)],
            ));
        }
    };
    let account = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SAM"),
        Some("SAM\\Domains\\Account"),
        16,
        0,
    )?;
    let sam_f = account
        .keys
        .iter()
        .flat_map(|key| &key.values)
        .find(|value| value.name.eq_ignore_ascii_case("F"))
        .and_then(value_bytes);
    let Some(sam_f) = sam_f else {
        return Ok(blocked_with_diagnostics(
            Some(layout),
            processes.status,
            hives.status,
            "SAM\\Domains\\Account\\F could not be read.",
            vec![format!("SAM account-key status is {}.", account.status)],
        ));
    };
    let sam_key_revision = sam_f.first().copied();
    let hbootkey = match decrypt_hbootkey(&sam_f, &bootkey) {
        Ok(key) => key,
        Err(error) => {
            return Ok(blocked_with_diagnostics(
                Some(layout),
                processes.status,
                hives.status,
                &format!("Could not decrypt the SAM hashed boot key: {error:#}"),
                vec![format!("SAM key revision is {:?}.", sam_key_revision)],
            ));
        }
    };
    let users = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SAM"),
        Some("SAM\\Domains\\Account\\Users"),
        max_results.saturating_add(1),
        1,
    )?;
    let mut entries = Vec::new();
    let mut truncated = users.truncated;
    for key in users.keys.iter().filter(|key| {
        key.path
            .rsplit('\\')
            .next()
            .is_some_and(|name| name.len() <= 8 && name != "Users")
    }) {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(rid_text) = key.path.rsplit('\\').next() else {
            continue;
        };
        let Ok(rid) = u32::from_str_radix(rid_text, 16) else {
            continue;
        };
        let Some(v_value) = key
            .values
            .iter()
            .find(|value| value.name.eq_ignore_ascii_case("V"))
        else {
            continue;
        };
        let result = value_bytes(v_value)
            .context("user V value bytes are unavailable")
            .and_then(|data| decode_user_record(&data, rid, &hbootkey));
        match result {
            Ok((username, lm_hash, nt_hash)) => entries.push(WindowsHashdumpEntry {
                username,
                rid,
                lm_hash,
                nt_hash,
                status: "found",
                diagnostic: None,
            }),
            Err(error) => {
                let diagnostic = format!("RID {rid} ({}): {error:#}", key.path);
                diagnostics.push(diagnostic.clone());
                entries.push(WindowsHashdumpEntry {
                    username: "<unavailable>".to_string(),
                    rid,
                    lm_hash: "<unavailable>".to_string(),
                    nt_hash: "<unavailable>".to_string(),
                    status: "incomplete",
                    diagnostic: Some(diagnostic),
                });
            }
        }
    }
    if processes.status != "found" {
        diagnostics.push(format!("Process scan status is {}.", processes.status));
    }
    if hives.status != "found" {
        diagnostics.push(format!("Registry hive scan status is {}.", hives.status));
    }
    for result in [&system_select, &lsa, &account, &users] {
        if result.status == "incomplete" {
            diagnostics.push(format!(
                "Registry traversal of {:?} returned incomplete coverage.",
                result.requested_key_path
            ));
        }
        diagnostics.extend(result.hive_diagnostics.iter().take(8).cloned());
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsHashdumpResult {
        extractor: "windows_hashdump",
        status,
        selected_layout: Some(layout),
        process_scan_status: processes.status,
        hive_scan_status: hives.status,
        system_hive_status: system_select.status,
        sam_hive_status: if users.status == "not_found" || account.status == "not_found" {
            "not_found"
        } else {
            users.status
        },
        bootkey_status: "found",
        sam_key_revision,
        users_scanned: entries.len(),
        entries,
        truncated,
        diagnostics,
        limitations: vec![
            "Decrypts local SAM LM/NT password hashes using the active SYSTEM control set; domain credentials, cached logons, LSA secrets, and DPAPI master keys are separate plugins.",
            "Supports SAM hashed-boot-key revisions 2 (RC4/MD5) and 3 (AES), and per-user hash revisions 1 and 2. Unreadable hives or unsupported revisions remain explicit.",
            "Hash extraction demonstrates recoverable stored verifier material; it does not reveal plaintext passwords or prove that an account was used during the capture.",
        ],
    })
}

pub(crate) fn derive_bootkey(keys: &[WindowsRegistryKey], lsa_path: &str) -> Result<[u8; 16]> {
    const COMPONENTS: [&str; 4] = ["JD", "Skew1", "GBG", "Data"];
    const PERMUTATION: [usize; 16] = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];
    let mut hex = String::new();
    for component in COMPONENTS {
        let expected = format!("{lsa_path}\\{component}");
        let class_name = keys
            .iter()
            .find(|key| key.path.eq_ignore_ascii_case(&expected))
            .and_then(|key| key.class_name.as_deref())
            .with_context(|| format!("registry class string missing for {component}"))?;
        if class_name.len() != 8 || !class_name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("registry class string for {component} is not eight hexadecimal characters");
        }
        hex.push_str(class_name);
    }
    let scrambled = decode_hex(&hex)?;
    let mut bootkey = [0u8; 16];
    for (index, source) in PERMUTATION.iter().enumerate() {
        bootkey[index] = scrambled[*source];
    }
    Ok(bootkey)
}

fn decrypt_hbootkey(sam_f: &[u8], bootkey: &[u8; 16]) -> Result<[u8; 16]> {
    match sam_f.first().copied().context("SAM F value is empty")? {
        2 => {
            let salt = sam_f
                .get(0x70..0x80)
                .context("revision 2 SAM F salt is truncated")?;
            let encrypted = sam_f
                .get(0x80..0xa0)
                .context("revision 2 SAM F encrypted key is truncated")?;
            let mut md5 = Md5::new();
            md5.update(salt);
            md5.update(QWERTY);
            md5.update(bootkey);
            md5.update(DIGITS);
            let rc4_key = md5.finalize();
            let decrypted = rc4_crypt(&rc4_key, encrypted);
            decrypted
                .get(..16)
                .context("revision 2 hashed boot key is truncated")?
                .try_into()
                .map_err(Into::into)
        }
        3 => {
            let iv = sam_f
                .get(0x78..0x88)
                .context("revision 3 SAM F IV is truncated")?;
            let encrypted = sam_f
                .get(0x88..0xa8)
                .context("revision 3 SAM F encrypted key is truncated")?;
            let decrypted = aes_cbc_decrypt(bootkey, iv, encrypted)?;
            decrypted
                .get(..16)
                .context("revision 3 hashed boot key is truncated")?
                .try_into()
                .map_err(Into::into)
        }
        revision => bail!("unsupported SAM hashed-boot-key revision {revision}"),
    }
}

fn decode_user_record(
    data: &[u8],
    rid: u32,
    hbootkey: &[u8; 16],
) -> Result<(String, String, String)> {
    if data.len() < 0xb0 {
        bail!("SAM user V record is shorter than its fixed header");
    }
    let username_offset = read_u32(data, 0x0c)? as usize;
    let username_length = read_u32(data, 0x10)? as usize;
    let username_start = username_offset
        .checked_add(0xcc)
        .context("username offset overflow")?;
    let username_end = username_start
        .checked_add(username_length)
        .context("username length overflow")?;
    if username_length > 16 * 1024 || username_end > data.len() || username_length % 2 != 0 {
        bail!("SAM username range is outside the V record");
    }
    let username_units = data[username_start..username_end]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    let username = String::from_utf16_lossy(&username_units);
    let lm_offset = (read_u32(data, 0x9c)? as usize)
        .checked_add(0xcc)
        .context("LM hash offset overflow")?;
    let lm_length = read_u32(data, 0xa0)? as usize;
    let nt_offset = (read_u32(data, 0xa8)? as usize)
        .checked_add(0xcc)
        .context("NT hash offset overflow")?;
    let nt_length = read_u32(data, 0xac)? as usize;
    let lm_hash = decode_stored_hash(data, lm_offset, lm_length, rid, hbootkey, b"LMPASSWORD\0")?
        .unwrap_or_else(|| EMPTY_LM_HASH.to_string());
    let nt_hash = decode_stored_hash(data, nt_offset, nt_length, rid, hbootkey, b"NTPASSWORD\0")?
        .unwrap_or_else(|| EMPTY_NT_HASH.to_string());
    Ok((username, lm_hash, nt_hash))
}

fn decode_stored_hash(
    data: &[u8],
    offset: usize,
    length: usize,
    rid: u32,
    hbootkey: &[u8; 16],
    password_tag: &[u8],
) -> Result<Option<String>> {
    if length == 0 {
        return Ok(None);
    }
    let record_header = data
        .get(
            offset
                ..offset
                    .checked_add(4)
                    .context("hash record offset overflow")?,
        )
        .context("SAM hash record header lies outside the V record")?;
    let revision = record_header[2];
    let decrypted = match revision {
        1 if length == 20 => {
            let encrypted = data
                .get(offset + 4..offset + 20)
                .context("revision 1 encrypted hash is truncated")?;
            let mut md5 = Md5::new();
            md5.update(hbootkey);
            md5.update(rid.to_le_bytes());
            md5.update(password_tag);
            let rc4_key = md5.finalize();
            let obfuscated = rc4_crypt(&rc4_key, encrypted);
            decrypt_rid_des(&obfuscated, rid)?
        }
        2 if length == 56 => {
            let salt = data
                .get(offset + 4..offset + 20)
                .context("revision 2 hash IV is truncated")?;
            let encrypted = data
                .get(offset + 20..offset + 52)
                .context("revision 2 encrypted hash is truncated")?;
            let obfuscated = aes_cbc_decrypt(hbootkey, salt, encrypted)?;
            decrypt_rid_des(&obfuscated, rid)?
        }
        _ => bail!("unsupported SAM hash revision {revision} with declared length {length}"),
    };
    Ok(Some(to_hex(&decrypted)))
}

fn decrypt_rid_des(obfuscated: &[u8], rid: u32) -> Result<[u8; 16]> {
    let (first_key, second_key) = rid_des_keys(rid);
    let first_cipher =
        Des::new_from_slice(&first_key).map_err(|_| anyhow::anyhow!("invalid RID DES key"))?;
    let second_cipher =
        Des::new_from_slice(&second_key).map_err(|_| anyhow::anyhow!("invalid RID DES key"))?;
    let mut result = [0u8; 16];
    let first = obfuscated
        .get(..8)
        .context("decrypted hash is shorter than 16 bytes")?;
    let second = obfuscated
        .get(8..16)
        .context("decrypted hash is shorter than 16 bytes")?;
    let mut first_block = GenericArray::clone_from_slice(first);
    first_cipher.decrypt_block(&mut first_block);
    result[..8].copy_from_slice(&first_block);
    let mut second_block = GenericArray::clone_from_slice(second);
    second_cipher.decrypt_block(&mut second_block);
    result[8..].copy_from_slice(&second_block);
    Ok(result)
}

fn rid_des_keys(rid: u32) -> ([u8; 8], [u8; 8]) {
    let bytes = rid.to_le_bytes();
    let first = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1], bytes[2],
    ];
    let second = [
        bytes[3], bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1],
    ];
    (expand_des_key(first), expand_des_key(second))
}

fn expand_des_key(source: [u8; 7]) -> [u8; 8] {
    let mut key = [
        source[0] >> 1,
        (source[0] << 6) | (source[1] >> 2),
        (source[1] << 5) | (source[2] >> 3),
        (source[2] << 4) | (source[3] >> 4),
        (source[3] << 3) | (source[4] >> 5),
        (source[4] << 2) | (source[5] >> 6),
        (source[5] << 1) | (source[6] >> 7),
        source[6],
    ];
    for byte in &mut key {
        *byte &= 0xfe;
        if byte.count_ones() % 2 == 0 {
            *byte |= 1;
        }
    }
    key
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], encrypted: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 16 || iv.len() != 16 || encrypted.is_empty() || encrypted.len() % 16 != 0 {
        bail!("AES-CBC key, IV, or encrypted data has an invalid length");
    }
    let cipher = Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?;
    let mut previous: [u8; 16] = iv.try_into()?;
    let mut plaintext = Vec::with_capacity(encrypted.len());
    for encrypted_block in encrypted.chunks_exact(16) {
        let mut block = GenericArray::clone_from_slice(encrypted_block);
        cipher.decrypt_block(&mut block);
        for index in 0..16 {
            plaintext.push(block[index] ^ previous[index]);
        }
        previous.copy_from_slice(encrypted_block);
    }
    Ok(plaintext)
}

fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut state = [0u8; 256];
    for (index, value) in state.iter_mut().enumerate() {
        *value = index as u8;
    }
    let mut j = 0usize;
    for index in 0..256 {
        j = (j + usize::from(state[index]) + usize::from(key[index % key.len()])) & 0xff;
        state.swap(index, j);
    }
    let mut i = 0usize;
    j = 0;
    data.iter()
        .map(|byte| {
            i = (i + 1) & 0xff;
            j = (j + usize::from(state[i])) & 0xff;
            state.swap(i, j);
            let key_byte = state[(usize::from(state[i]) + usize::from(state[j])) & 0xff];
            byte ^ key_byte
        })
        .collect()
}

fn value_bytes(value: &WindowsRegistryValue) -> Option<Vec<u8>> {
    (value.data_status == "read")
        .then(|| value.data_hex.as_deref())
        .flatten()
        .and_then(|hex| decode_hex(hex).ok())
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        bail!("hexadecimal registry data has an odd number of digits");
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair)?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        data.get(offset..offset + 4)
            .context("registry value is truncated")?
            .try_into()?,
    ))
}

fn blocked_result(
    layout: Option<&'static str>,
    process_status: &'static str,
    hive_status: &'static str,
    diagnostic: &str,
) -> WindowsHashdumpResult {
    blocked_with_diagnostics(layout, process_status, hive_status, diagnostic, Vec::new())
}

fn blocked_with_diagnostics(
    layout: Option<&'static str>,
    process_status: &'static str,
    hive_status: &'static str,
    diagnostic: &str,
    mut diagnostics: Vec<String>,
) -> WindowsHashdumpResult {
    diagnostics.insert(0, diagnostic.to_string());
    WindowsHashdumpResult {
        extractor: "windows_hashdump",
        status: "blocked",
        selected_layout: layout,
        process_scan_status: process_status,
        hive_scan_status: hive_status,
        system_hive_status: "unavailable",
        sam_hive_status: "unavailable",
        bootkey_status: "unavailable",
        sam_key_revision: None,
        users_scanned: 0,
        entries: Vec::new(),
        truncated: false,
        diagnostics,
        limitations: vec![
            "Decrypts local SAM LM/NT password hashes using the active SYSTEM control set; domain credentials, cached logons, LSA secrets, and DPAPI master keys are separate plugins.",
            "Hash extraction does not reveal plaintext passwords or prove that an account was used during the capture.",
        ],
    }
}
