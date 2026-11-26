use anyhow::{Context, Result};
use roxmltree::{Document, Node};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::image::MemoryImage;

const PAGE_SIZE: usize = 4096;
const SCAN_OVERLAP: usize = PAGE_SIZE;
const MAX_XML_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RULES: usize = 4096;
const MAX_TERMS_PER_RULE: usize = 1024;
const MAX_TERM_BYTES: usize = PAGE_SIZE;
pub const DEFAULT_MAX_PAGES: u64 = 20_000_000;
const HARD_MAX_PAGES: u64 = 100_000_000;

#[derive(Clone, Debug, Serialize)]
pub struct PatchPreview {
    pub offset_in_page: usize,
    pub address: Option<u64>,
    pub file_offset: u64,
    pub before_hex: String,
    pub after_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PatchMatch {
    pub name: String,
    pub page_address: Option<u64>,
    pub source_file_offset: u64,
    pub patches: Vec<PatchPreview>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PatcherResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub image_format: crate::image::ImageFormat,
    pub patch_file: String,
    pub rules_loaded: usize,
    pub pages_scanned: u64,
    pub matched_rules: usize,
    pub matches: Vec<PatchMatch>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ByteTerm {
    offset: usize,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct PatchRule {
    name: String,
    constraints: Vec<ByteTerm>,
    patches: Vec<ByteTerm>,
}

pub fn scan_patcher(
    image: &MemoryImage,
    patch_file: impl AsRef<Path>,
    max_pages: u64,
) -> Result<PatcherResult> {
    let patch_file = patch_file.as_ref();
    let metadata = fs::metadata(patch_file)
        .with_context(|| format!("cannot read patch file {}", patch_file.display()))?;
    anyhow::ensure!(metadata.is_file(), "patch input must be a regular file");
    anyhow::ensure!(
        metadata.len() <= MAX_XML_BYTES,
        "patch XML exceeds the {} MiB limit",
        MAX_XML_BYTES / (1024 * 1024)
    );
    let mut file = fs::File::open(patch_file)
        .with_context(|| format!("cannot read patch file {}", patch_file.display()))?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.by_ref()
        .take(MAX_XML_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read patch XML")?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_XML_BYTES,
        "patch XML grew beyond the {} MiB limit while reading",
        MAX_XML_BYTES / (1024 * 1024)
    );
    let xml = std::str::from_utf8(&bytes).context("patch XML is not UTF-8")?;
    let rules = parse_patch_rules(xml)?;
    let max_pages = max_pages.clamp(1, HARD_MAX_PAGES);
    if image.memory_regions().is_empty()
        && image.format() != crate::image::ImageFormat::RawOrUnknown
    {
        return Ok(PatcherResult {
            extractor: "patcher",
            status: "blocked",
            image_format: image.format(),
            patch_file: patch_file.display().to_string(),
            rules_loaded: rules.len(),
            pages_scanned: 0,
            matched_rules: 0,
            matches: Vec::new(),
            truncated: false,
            diagnostics: vec![
                "This recognized container format has no parsed physical map for patch scanning."
                    .into(),
            ],
            completed_checks: Vec::new(),
            limitations: limitations(),
        });
    }

    let mut state = ScanState {
        rules,
        matches: Vec::new(),
        matched_rules: HashSet::new(),
        pages_scanned: 0,
        max_pages,
        truncated: false,
    };
    if image.memory_regions().is_empty() {
        image.scan_chunks_while(SCAN_OVERLAP, |file_start, owned_end, bytes| {
            scan_chunk(
                &mut state,
                None,
                file_start as u64,
                owned_end - file_start,
                bytes,
            )
        })?;
    } else {
        image.scan_memory_chunks_while(
            SCAN_OVERLAP,
            |physical_start, file_start, owned_len, bytes| {
                scan_chunk(
                    &mut state,
                    Some(physical_start),
                    file_start,
                    owned_len,
                    bytes,
                )
            },
        )?;
    }

    let mut diagnostics = Vec::new();
    if state.truncated {
        diagnostics.push(format!(
            "Scanning stopped at the configured limit of {} pages.",
            state.max_pages
        ));
    }
    if image.memory_regions().is_empty() {
        diagnostics.push(
            "The image has no parsed physical map; matches use byte offsets, not verified physical addresses.".into(),
        );
    }
    let status = if state.truncated {
        "incomplete"
    } else if state.matches.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(PatcherResult {
        extractor: "patcher",
        status,
        image_format: image.format(),
        patch_file: patch_file.display().to_string(),
        rules_loaded: state.rules.len(),
        pages_scanned: state.pages_scanned,
        matched_rules: state.matches.len(),
        matches: state.matches,
        truncated: state.truncated,
        diagnostics,
        completed_checks: vec![
            "Every reported page satisfied all of its configured byte constraints.".into(),
            "Patch previews include the original bytes and proposed replacement bytes.".into(),
            "The source image was opened read-only; no patch was applied to it.".into(),
        ],
        limitations: limitations(),
    })
}

fn limitations() -> Vec<&'static str> {
    vec![
        "This is a read-only patch preview; applying patches or writing a modified image is not implemented.",
        "Only the pages represented by the current image mapping are scanned. Images without a parsed map use file offsets as unverified address surrogates.",
        "Constraints and replacements must each fit within one 4 KiB page; offsets are reduced modulo the page size to match Volatility's patch format.",
        "Each rule is reported only at its first matching page, matching Volatility's default one-match-per-rule scan behavior. Image comparison remains pending.",
    ]
}

struct ScanState {
    rules: Vec<PatchRule>,
    matches: Vec<PatchMatch>,
    matched_rules: HashSet<usize>,
    pages_scanned: u64,
    max_pages: u64,
    truncated: bool,
}

fn scan_chunk(
    state: &mut ScanState,
    physical_start: Option<u64>,
    file_start: u64,
    owned_len: usize,
    bytes: &[u8],
) -> Result<bool> {
    let start = physical_start.unwrap_or(file_start);
    let alignment = (PAGE_SIZE as u64 - start % PAGE_SIZE as u64) % PAGE_SIZE as u64;
    let Ok(mut relative) = usize::try_from(alignment) else {
        return Ok(true);
    };
    while relative < owned_len {
        if state.matched_rules.len() == state.rules.len() {
            return Ok(false);
        }
        if state.pages_scanned >= state.max_pages {
            state.truncated = true;
            return Ok(false);
        }
        let Some(page_end) = relative.checked_add(PAGE_SIZE) else {
            break;
        };
        if page_end > bytes.len() {
            break;
        }
        let page_address = physical_start.map(|base| base + relative as u64);
        let page_file_offset = file_start + relative as u64;
        state.pages_scanned = state.pages_scanned.saturating_add(1);
        let mut newly_matched = Vec::new();
        for (rule_index, rule) in state.rules.iter().enumerate() {
            if state.matched_rules.contains(&rule_index)
                || !rule.constraints.iter().all(|term| {
                    let Some(end) = term.offset.checked_add(term.bytes.len()) else {
                        return false;
                    };
                    bytes
                        .get(relative + term.offset..relative + end)
                        .is_some_and(|actual| actual == term.bytes)
                })
            {
                continue;
            }
            let patches = rule
                .patches
                .iter()
                .map(|term| {
                    let start = relative + term.offset;
                    let end = start + term.bytes.len();
                    let before = &bytes[start..end];
                    PatchPreview {
                        offset_in_page: term.offset,
                        address: page_address.map(|address| address + term.offset as u64),
                        file_offset: page_file_offset + term.offset as u64,
                        before_hex: encode_hex(before),
                        after_hex: encode_hex(&term.bytes),
                    }
                })
                .collect();
            newly_matched.push((
                rule_index,
                PatchMatch {
                    name: rule.name.clone(),
                    page_address,
                    source_file_offset: page_file_offset,
                    patches,
                },
            ));
        }
        for (rule_index, found) in newly_matched {
            state.matched_rules.insert(rule_index);
            state.matches.push(found);
        }
        if state.matched_rules.len() == state.rules.len() {
            return Ok(false);
        }
        relative = relative.saturating_add(PAGE_SIZE);
    }
    Ok(true)
}

fn parse_patch_rules(xml: &str) -> Result<Vec<PatchRule>> {
    let document = Document::parse(xml).context("patch XML is malformed")?;
    let mut rules = Vec::new();
    for node in document.root_element().children().filter(Node::is_element) {
        if node.tag_name().name() != "patchinfo" {
            continue;
        }
        anyhow::ensure!(
            node.attribute("method").unwrap_or("nomethod") == "pagescan",
            "patch rule uses an unsupported method"
        );
        let name = node.attribute("name").unwrap_or("Unlabelled").to_string();
        let mut constraints_node = None;
        let mut patches_node = None;
        for child in node.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "constraints" => constraints_node = Some(child),
                "patches" => patches_node = Some(child),
                _ => {}
            }
        }
        let constraints_node = constraints_node.context("patch rule has no constraints element")?;
        let patches_node = patches_node.context("patch rule has no patches element")?;
        let constraints = parse_terms(constraints_node, "match")?;
        let patches = parse_terms(patches_node, "setbytes")?;
        anyhow::ensure!(
            !constraints.is_empty(),
            "patch rule has no byte constraints"
        );
        anyhow::ensure!(!patches.is_empty(), "patch rule has no byte replacements");
        anyhow::ensure!(rules.len() < MAX_RULES, "patch file exceeds the rule limit");
        rules.push(PatchRule {
            name,
            constraints,
            patches,
        });
    }
    anyhow::ensure!(!rules.is_empty(), "patch XML contains no pagescan rules");
    Ok(rules)
}

fn parse_terms(parent: Node<'_, '_>, tag_name: &str) -> Result<Vec<ByteTerm>> {
    let mut terms = Vec::new();
    for node in parent.children().filter(Node::is_element) {
        if node.tag_name().name() != tag_name {
            continue;
        }
        anyhow::ensure!(
            terms.len() < MAX_TERMS_PER_RULE,
            "patch rule exceeds its term limit"
        );
        let raw_offset = node
            .attribute("offset")
            .context("patch term has no offset attribute")?;
        let offset = parse_offset(raw_offset)? % PAGE_SIZE;
        let bytes = parse_hex(node.text().unwrap_or_default())?;
        anyhow::ensure!(!bytes.is_empty(), "patch term has empty byte data");
        anyhow::ensure!(bytes.len() <= MAX_TERM_BYTES, "patch term exceeds one page");
        anyhow::ensure!(
            offset
                .checked_add(bytes.len())
                .is_some_and(|end| end <= PAGE_SIZE),
            "patch term crosses a 4 KiB page boundary"
        );
        terms.push(ByteTerm { offset, bytes });
    }
    terms.sort_by(|left, right| {
        left.offset
            .cmp(&right.offset)
            .then_with(|| left.bytes.cmp(&right.bytes))
    });
    terms.dedup();
    Ok(terms)
}

fn parse_offset(value: &str) -> Result<usize> {
    let (digits, radix) = if let Some(value) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        (value, 16)
    } else {
        (value, 10)
    };
    usize::from_str_radix(digits, radix).context("patch offset is not a valid decimal or hex value")
}

fn parse_hex(value: &str) -> Result<Vec<u8>> {
    let digits = value
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    anyhow::ensure!(
        digits.len() % 2 == 0,
        "patch byte string has an odd number of hex digits"
    );
    let mut output = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
        let high = hex_digit(pair[0]).context("patch byte string contains non-hex characters")?;
        let low = hex_digit(pair[1]).context("patch byte string contains non-hex characters")?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0xf) as usize] as char);
    }
    output
}
