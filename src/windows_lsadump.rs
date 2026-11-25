use aes::Aes256;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use anyhow::{Context, Result, bail};
use des::Des;
use md5::{Digest, Md5};
use serde::Serialize;
use sha2::Sha256;

use crate::image::MemoryImage;
use crate::windows_hashdump::derive_bootkey;
use crate::windows_processes::scan_windows_processes;
use crate::windows_registry::{WindowsRegistryValue, extract_windows_registry_from_hives};
use crate::windows_registry_hives::extract_windows_registry_hives;

const MAX_SECRETS: usize = 100_000;
const MAX_SECRET_SIZE: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsLsaSecret {
    pub name: String,
    pub plaintext_hex: String,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsLsaDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub process_scan_status: &'static str,
    pub hive_scan_status: &'static str,
    pub system_hive_status: &'static str,
    pub security_hive_status: &'static str,
    pub bootkey_status: &'static str,
    pub lsa_key_status: &'static str,
    pub vista_crypto: Option<bool>,
    pub secrets_scanned: usize,
    pub secrets: Vec<WindowsLsaSecret>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_lsadump(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsLsaDumpResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_lsadump(image, &processes, &hives, max_results)
}

pub(crate) fn extract_windows_lsadump(
    image: &MemoryImage,
    processes: &crate::windows_processes::WindowsProcessResult,
    hives: &crate::windows_registry_hives::WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsLsaDumpResult> {
    let max_results = max_results.clamp(1, MAX_SECRETS);
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked_result(
            None,
            processes.status,
            hives.status,
            "Windows build context is unsupported.",
        ));
    };
    let vista_crypto = !matches!(layout, "Windows XP SP2 x86" | "Windows XP SP3 x86");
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
                .and_then(|data| <[u8; 4]>::try_from(data).ok())
        })
        .map(u32::from_le_bytes);
    let Some(current_control_set) = current_control_set.filter(|number| (1..=999).contains(number))
    else {
        return Ok(blocked_with_status(
            Some(layout),
            processes.status,
            hives.status,
            system_select.status,
            "unavailable",
            "unavailable",
            Some(vista_crypto),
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
        Ok(bootkey) => bootkey,
        Err(error) => {
            return Ok(blocked_with_status(
                Some(layout),
                processes.status,
                hives.status,
                system_select.status,
                "unavailable",
                "unavailable",
                Some(vista_crypto),
                &format!("Could not reconstruct the SYSTEM boot key: {error:#}"),
                vec![format!("SYSTEM LSA registry status is {}.", lsa.status)],
            ));
        }
    };
    let policy_path = if vista_crypto {
        "Policy\\PolEKList"
    } else {
        "Policy\\PolSecretEncryptionKey"
    };
    let policy = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SECURITY"),
        Some(policy_path),
        8,
        0,
    )?;
    let encrypted_lsa_key = policy
        .keys
        .iter()
        .flat_map(|key| &key.values)
        .find(|value| value.data_status == "read")
        .and_then(value_bytes);
    let Some(encrypted_lsa_key) = encrypted_lsa_key else {
        return Ok(blocked_with_status(
            Some(layout),
            processes.status,
            hives.status,
            system_select.status,
            "unavailable",
            "unavailable",
            Some(vista_crypto),
            "The SECURITY LSA key registry value could not be read.",
            vec![format!("SECURITY policy key status is {}.", policy.status)],
        ));
    };
    let lsa_key = match decrypt_lsa_key(&encrypted_lsa_key, &bootkey, vista_crypto) {
        Ok(key) => key,
        Err(error) => {
            return Ok(blocked_with_status(
                Some(layout),
                processes.status,
                hives.status,
                system_select.status,
                "unavailable",
                "unavailable",
                Some(vista_crypto),
                &format!("Could not decrypt the SECURITY LSA key: {error:#}"),
                vec![format!("SECURITY policy key status is {}.", policy.status)],
            ));
        }
    };
    let stored_secrets = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SECURITY"),
        Some("Policy\\Secrets"),
        max_results.saturating_mul(4).min(MAX_SECRETS),
        3,
    )?;
    let mut secrets = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = stored_secrets.truncated;
    for currval in stored_secrets
        .keys
        .iter()
        .filter(|key| key.path.to_ascii_lowercase().ends_with("\\currval"))
    {
        if secrets.len() >= max_results {
            truncated = true;
            break;
        }
        let name = currval
            .path
            .rsplit('\\')
            .nth(1)
            .unwrap_or("<unknown>")
            .to_string();
        let value = currval.values.first();
        let decoded = value
            .and_then(value_bytes)
            .context("CurrVal data is unavailable")
            .and_then(|encrypted| decrypt_secret(&encrypted, &lsa_key, vista_crypto));
        match decoded {
            Ok(plaintext) => secrets.push(WindowsLsaSecret {
                name,
                plaintext_hex: to_hex(&plaintext),
                status: "found",
                diagnostic: None,
            }),
            Err(error) => {
                let diagnostic = format!("{}: {error:#}", currval.path);
                diagnostics.push(diagnostic.clone());
                secrets.push(WindowsLsaSecret {
                    name,
                    plaintext_hex: String::new(),
                    status: "unavailable",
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
    for result in [&system_select, &lsa, &policy, &stored_secrets] {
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
    } else if secrets.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsLsaDumpResult {
        extractor: "windows_lsadump",
        status,
        selected_layout: Some(layout),
        process_scan_status: processes.status,
        hive_scan_status: hives.status,
        system_hive_status: system_select.status,
        security_hive_status: stored_secrets.status,
        bootkey_status: "found",
        lsa_key_status: "found",
        vista_crypto: Some(vista_crypto),
        secrets_scanned: secrets.len(),
        secrets,
        truncated,
        diagnostics,
        limitations: vec![
            "Decrypts named SECURITY Policy\\Secrets\\*\\CurrVal data; secret schemas are not interpreted and old CurrVal/OldVal history is not emitted.",
            "Uses the active SYSTEM control set and supports XP SP3 legacy DES/RC4 and Vista-or-later AES LSA formats on registry layouts already supported by MAE.",
            "LSA secrets can contain service credentials and other sensitive material. Decoded bytes are returned as hex without semantic classification.",
        ],
    })
}

fn decrypt_lsa_key(encrypted: &[u8], bootkey: &[u8; 16], vista_crypto: bool) -> Result<Vec<u8>> {
    if vista_crypto {
        let plaintext = decrypt_aes_blob(encrypted, bootkey)?;
        return Ok(plaintext
            .get(68..100)
            .context("PolEKList plaintext does not contain the LSA key")?
            .to_vec());
    }
    let salt = encrypted
        .get(60..76)
        .context("legacy LSA key salt is truncated")?;
    let mut md5 = Md5::new();
    md5.update(bootkey);
    for _ in 0..1000 {
        md5.update(salt);
    }
    let rc4_key = md5.finalize();
    let obfuscated = encrypted
        .get(12..60)
        .context("legacy encrypted LSA key is truncated")?;
    rc4_crypt(&rc4_key, obfuscated)
        .get(16..32)
        .map(<[u8]>::to_vec)
        .context("legacy LSA key plaintext is truncated")
}

fn decrypt_secret(encrypted: &[u8], key: &[u8], vista_crypto: bool) -> Result<Vec<u8>> {
    if encrypted.is_empty() || encrypted.len() > MAX_SECRET_SIZE {
        bail!("encrypted LSA secret has an invalid length");
    }
    if vista_crypto {
        return decrypt_aes_blob(encrypted, key);
    }
    let encrypted_data = encrypted
        .get(12..)
        .context("legacy LSA secret header is truncated")?;
    let decrypted = decrypt_system_function005(encrypted_data, key)?;
    let length = u32::from_le_bytes(
        decrypted
            .get(..4)
            .context("legacy secret plaintext header is truncated")?
            .try_into()?,
    ) as usize;
    let end = 8usize
        .checked_add(length)
        .context("legacy secret length overflow")?;
    Ok(decrypted
        .get(8..end)
        .context("legacy secret length exceeds decrypted payload")?
        .to_vec())
}

fn decrypt_aes_blob(encrypted: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if encrypted.len() < 60 {
        bail!("AES-protected LSA structure is shorter than its salt header");
    }
    let salt = encrypted.get(28..60).context("LSA AES salt is truncated")?;
    let mut sha = Sha256::new();
    sha.update(key);
    for _ in 0..1000 {
        sha.update(salt);
    }
    let aes_key = sha.finalize();
    let cipher =
        Aes256::new_from_slice(&aes_key).map_err(|_| anyhow::anyhow!("invalid derived AES key"))?;
    let zero_iv = [0u8; 16];
    let mut plaintext = Vec::new();
    for chunk in encrypted[60..].chunks(16) {
        let mut padded = [0u8; 16];
        padded[..chunk.len()].copy_from_slice(chunk);
        let mut block = GenericArray::clone_from_slice(&padded);
        cipher.decrypt_block(&mut block);
        for index in 0..16 {
            plaintext.push(block[index] ^ zero_iv[index]);
        }
    }
    Ok(plaintext)
}

fn decrypt_system_function005(encrypted: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if key.len() < 7 {
        bail!("legacy LSA key is shorter than one DES key block");
    }
    let mut plaintext = Vec::with_capacity(encrypted.len().div_ceil(8) * 8);
    let mut key_offset = 0usize;
    for chunk in encrypted.chunks(8) {
        let mut padded = [0u8; 8];
        padded[..chunk.len()].copy_from_slice(chunk);
        let key_end = key_offset.saturating_add(7).min(key.len());
        let mut key_bytes = [0u8; 7];
        let key_chunk = &key[key_offset..key_end];
        key_bytes[..key_chunk.len()].copy_from_slice(key_chunk);
        let des_key = expand_des_key(key_bytes);
        let cipher = Des::new_from_slice(&des_key)
            .map_err(|_| anyhow::anyhow!("invalid legacy LSA DES key"))?;
        let mut block = GenericArray::clone_from_slice(&padded);
        cipher.decrypt_block(&mut block);
        plaintext.extend_from_slice(&block);
        key_offset += 7;
        if key.len().saturating_sub(key_offset) < 7 {
            key_offset = key.len().saturating_sub(key_offset);
        }
    }
    Ok(plaintext)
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

fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut state = [0u8; 256];
    for (index, byte) in state.iter_mut().enumerate() {
        *byte = index as u8;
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
            byte ^ state[(usize::from(state[i]) + usize::from(state[j])) & 0xff]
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
        bail!("registry hex value has an odd number of digits");
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair)?;
            Ok(u8::from_str_radix(text, 16)?)
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn blocked_result(
    layout: Option<&'static str>,
    process_status: &'static str,
    hive_status: &'static str,
    diagnostic: &str,
) -> WindowsLsaDumpResult {
    blocked_with_status(
        layout,
        process_status,
        hive_status,
        "unavailable",
        "unavailable",
        "unavailable",
        None,
        diagnostic,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn blocked_with_status(
    layout: Option<&'static str>,
    process_status: &'static str,
    hive_status: &'static str,
    system_status: &'static str,
    security_status: &'static str,
    lsa_key_status: &'static str,
    vista_crypto: Option<bool>,
    diagnostic: &str,
    mut diagnostics: Vec<String>,
) -> WindowsLsaDumpResult {
    diagnostics.insert(0, diagnostic.to_string());
    WindowsLsaDumpResult {
        extractor: "windows_lsadump",
        status: "blocked",
        selected_layout: layout,
        process_scan_status: process_status,
        hive_scan_status: hive_status,
        system_hive_status: system_status,
        security_hive_status: security_status,
        bootkey_status: "unavailable",
        lsa_key_status,
        vista_crypto,
        secrets_scanned: 0,
        secrets: Vec::new(),
        truncated: false,
        diagnostics,
        limitations: vec![
            "Decrypts named SECURITY Policy\\Secrets\\*\\CurrVal data; secret schemas are not interpreted and old CurrVal/OldVal history is not emitted.",
            "Supports XP SP3 legacy DES/RC4 and Vista-or-later AES LSA formats on registry layouts already supported by MAE.",
        ],
    }
}
