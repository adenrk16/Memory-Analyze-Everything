use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use anyhow::{Context, Result, bail};
use md5::{Digest, Md5};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_lsadump::extract_windows_lsadump;
use crate::windows_processes::scan_windows_processes;
use crate::windows_registry::{WindowsRegistryValue, extract_windows_registry_from_hives};
use crate::windows_registry_hives::extract_windows_registry_hives;

const MAX_CACHED_CREDENTIALS: usize = 100_000;
const MAX_CACHE_ENTRY_SIZE: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCachedCredential {
    pub cache_entry: String,
    pub username: String,
    pub domain: String,
    pub domain_name: String,
    pub cached_hash: String,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCachedumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub process_scan_status: &'static str,
    pub hive_scan_status: &'static str,
    pub lsa_dump_status: &'static str,
    pub security_hive_status: &'static str,
    pub nlkm_status: &'static str,
    pub vista_crypto: Option<bool>,
    pub credentials_scanned: usize,
    pub credentials: Vec<WindowsCachedCredential>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_cachedump(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsCachedumpResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_cachedump(image, &processes, &hives, max_results)
}

fn extract_windows_cachedump(
    image: &MemoryImage,
    processes: &crate::windows_processes::WindowsProcessResult,
    hives: &crate::windows_registry_hives::WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsCachedumpResult> {
    let max_results = max_results.clamp(1, MAX_CACHED_CREDENTIALS);
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked_result(
            None,
            processes.status,
            hives.status,
            "Windows build context is unsupported.",
        ));
    };
    let vista_crypto = !matches!(layout, "Windows XP SP2 x86" | "Windows XP SP3 x86");
    let lsa = extract_windows_lsadump(image, processes, hives, 100_000)?;
    let nlkm = lsa
        .secrets
        .iter()
        .find(|secret| secret.name.eq_ignore_ascii_case("NL$KM") && secret.status == "found")
        .map(|secret| decode_hex(&secret.plaintext_hex))
        .transpose()?;
    let Some(nlkm) = nlkm.filter(|nlkm| nlkm.len() >= 32) else {
        return Ok(blocked_with_diagnostics(
            Some(layout),
            processes.status,
            hives.status,
            lsa.status,
            "unavailable",
            Some(vista_crypto),
            "The decrypted SECURITY NL$KM secret was unavailable or shorter than 32 bytes.",
            lsa.diagnostics.clone(),
        ));
    };
    let cache = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SECURITY"),
        Some("Cache"),
        16,
        0,
    )?;
    let mut credentials = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = cache.truncated;
    let values = cache
        .keys
        .iter()
        .flat_map(|key| &key.values)
        .filter(|value| {
            !value.name.eq_ignore_ascii_case("NL$Control")
                && value.name.to_ascii_uppercase().starts_with("NL$")
        });
    for value in values {
        if credentials.len() >= max_results {
            truncated = true;
            break;
        }
        let entry_name = value.name.clone();
        let parsed = value_bytes(value)
            .context("cached credential registry value is unavailable")
            .and_then(|data| parse_cache_entry(&data))
            .and_then(|entry| {
                if entry.username_length == 0 {
                    return Ok(None);
                }
                let plaintext = if vista_crypto {
                    decrypt_aes_cbc(&nlkm[16..32], &entry.challenge, &entry.encrypted_data)?
                } else {
                    let hmac_key = hmac_md5(&nlkm, &entry.challenge);
                    rc4_crypt(&hmac_key, &entry.encrypted_data)
                };
                let parsed = parse_decrypted_cache(
                    &plaintext,
                    entry.username_length,
                    entry.domain_length,
                    entry.domain_name_length,
                )?;
                Ok(Some(parsed))
            });
        match parsed {
            Ok(Some((username, domain, domain_name, cached_hash))) => {
                credentials.push(WindowsCachedCredential {
                    cache_entry: entry_name,
                    username,
                    domain,
                    domain_name,
                    cached_hash: to_hex(&cached_hash),
                    status: "found",
                    diagnostic: None,
                });
            }
            Ok(None) => {}
            Err(error) => {
                let diagnostic = format!("{}: {error:#}", value.name);
                diagnostics.push(diagnostic.clone());
                credentials.push(WindowsCachedCredential {
                    cache_entry: entry_name,
                    username: "<unavailable>".to_string(),
                    domain: String::new(),
                    domain_name: String::new(),
                    cached_hash: String::new(),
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
    if cache.status == "incomplete" {
        diagnostics.push(format!(
            "SECURITY Cache registry status is {}.",
            cache.status
        ));
    }
    if lsa.status != "found" {
        diagnostics.push(format!("LSA prerequisite status is {}.", lsa.status));
    }
    diagnostics.extend(cache.hive_diagnostics.iter().take(8).cloned());
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if credentials.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsCachedumpResult {
        extractor: "windows_cachedump",
        status,
        selected_layout: Some(layout),
        process_scan_status: processes.status,
        hive_scan_status: hives.status,
        lsa_dump_status: lsa.status,
        security_hive_status: cache.status,
        nlkm_status: "found",
        vista_crypto: Some(vista_crypto),
        credentials_scanned: credentials.len(),
        credentials,
        truncated,
        diagnostics,
        limitations: vec![
            "Decrypts current SECURITY Cache NL$* entries using NL$KM; it does not recover plaintext passwords or identify active logons.",
            "Supports XP legacy RC4/HMAC-MD5 and Vista-or-later AES cache formats. Cache schemas beyond the fields used by Volatility are not decoded.",
            "The NL$KM secret and cache values must both be readable; registry coverage and image comparison remain pending.",
        ],
    })
}

#[derive(Clone, Debug)]
struct CacheEntryData {
    username_length: usize,
    domain_length: usize,
    domain_name_length: usize,
    encrypted_data: Vec<u8>,
    challenge: [u8; 16],
}

fn parse_cache_entry(data: &[u8]) -> Result<CacheEntryData> {
    if data.len() > MAX_CACHE_ENTRY_SIZE || data.len() < 96 {
        bail!("cached credential entry has an invalid length");
    }
    let username_length = usize::from(read_u16(data, 0)?);
    let domain_length = usize::from(read_u16(data, 2)?);
    let domain_name_length = usize::from(read_u16(data, 60)?);
    let challenge: [u8; 16] = data
        .get(64..80)
        .context("cached credential challenge is truncated")?
        .try_into()?;
    let encrypted_data = data
        .get(96..)
        .context("cached credential encrypted data is unavailable")?
        .to_vec();
    if encrypted_data.is_empty() || encrypted_data.len() > MAX_CACHE_ENTRY_SIZE - 96 {
        bail!("cached credential encrypted data has an invalid length");
    }
    Ok(CacheEntryData {
        username_length,
        domain_length,
        domain_name_length,
        encrypted_data,
        challenge,
    })
}

fn parse_decrypted_cache(
    data: &[u8],
    username_length: usize,
    domain_length: usize,
    domain_name_length: usize,
) -> Result<(String, String, String, Vec<u8>)> {
    if data.len() < 72 + 16 {
        bail!("decrypted cached credential payload is too short");
    }
    let username_start = 72usize;
    let username_end = username_start
        .checked_add(username_length)
        .context("username range overflow")?;
    let domain_start = username_end
        .checked_add(alignment_padding(username_length))
        .context("domain offset overflow")?;
    let domain_end = domain_start
        .checked_add(domain_length)
        .context("domain range overflow")?;
    let domain_name_start = domain_end
        .checked_add(alignment_padding(domain_length))
        .context("domain-name offset overflow")?;
    let domain_name_end = domain_name_start
        .checked_add(domain_name_length)
        .context("domain-name range overflow")?;
    let username = decode_utf16(
        data.get(username_start..username_end)
            .context("username is outside decrypted cache data")?,
    )?;
    let domain = decode_utf16(
        data.get(domain_start..domain_end)
            .context("domain is outside decrypted cache data")?,
    )?;
    let domain_name = decode_utf16(
        data.get(domain_name_start..domain_name_end)
            .context("domain name is outside decrypted cache data")?,
    )?;
    Ok((username, domain, domain_name, data[..16].to_vec()))
}

fn alignment_padding(length: usize) -> usize {
    if (length / 2) % 2 == 0 { 0 } else { 2 }
}

fn decrypt_aes_cbc(key: &[u8], iv: &[u8; 16], encrypted: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 16 || encrypted.is_empty() {
        bail!("cached credential AES key or ciphertext is invalid");
    }
    let cipher = Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?;
    let mut previous = *iv;
    let mut plaintext = Vec::with_capacity(encrypted.len().div_ceil(16) * 16);
    for chunk in encrypted.chunks(16) {
        let mut padded = [0u8; 16];
        padded[..chunk.len()].copy_from_slice(chunk);
        let mut block = GenericArray::clone_from_slice(&padded);
        cipher.decrypt_block(&mut block);
        for index in 0..16 {
            plaintext.push(block[index] ^ previous[index]);
        }
        previous = padded;
    }
    Ok(plaintext)
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut normalized = [0u8; 64];
    if key.len() > normalized.len() {
        let digest = Md5::digest(key);
        normalized[..digest.len()].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0x36u8; 64];
    let mut outer = [0x5cu8; 64];
    for index in 0..64 {
        inner[index] ^= normalized[index];
        outer[index] ^= normalized[index];
    }
    let mut inner_hash = Md5::new();
    inner_hash.update(inner);
    inner_hash.update(data);
    let inner_digest = inner_hash.finalize();
    let mut outer_hash = Md5::new();
    outer_hash.update(outer);
    outer_hash.update(inner_digest);
    outer_hash.finalize().into()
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

fn decode_utf16(data: &[u8]) -> Result<String> {
    if data.len() % 2 != 0 {
        bail!("cached credential string has an odd UTF-16 byte length");
    }
    let units = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    Ok(String::from_utf16_lossy(&units))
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

fn read_u16(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        data.get(offset..offset + 2)
            .context("cached credential header is truncated")?
            .try_into()?,
    ))
}

fn blocked_result(
    layout: Option<&'static str>,
    process_status: &'static str,
    hive_status: &'static str,
    diagnostic: &str,
) -> WindowsCachedumpResult {
    blocked_with_diagnostics(
        layout,
        process_status,
        hive_status,
        "unavailable",
        "unavailable",
        None,
        diagnostic,
        Vec::new(),
    )
}

fn blocked_with_diagnostics(
    layout: Option<&'static str>,
    process_status: &'static str,
    hive_status: &'static str,
    lsa_status: &'static str,
    nlkm_status: &'static str,
    vista_crypto: Option<bool>,
    diagnostic: &str,
    mut diagnostics: Vec<String>,
) -> WindowsCachedumpResult {
    diagnostics.insert(0, diagnostic.to_string());
    WindowsCachedumpResult {
        extractor: "windows_cachedump",
        status: "blocked",
        selected_layout: layout,
        process_scan_status: process_status,
        hive_scan_status: hive_status,
        lsa_dump_status: lsa_status,
        security_hive_status: "unavailable",
        nlkm_status,
        vista_crypto,
        credentials_scanned: 0,
        credentials: Vec::new(),
        truncated: false,
        diagnostics,
        limitations: vec![
            "Decrypts current SECURITY Cache NL$* entries using NL$KM; it does not recover plaintext passwords or identify active logons.",
            "Supports XP legacy RC4/HMAC-MD5 and Vista-or-later AES cache formats. Cache schemas beyond the fields used by Volatility are not decoded.",
        ],
    }
}
