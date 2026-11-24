use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64, scan_macos_processes,
};

const MAX_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MAX_LINES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosDmesgResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub message_buffer_address: Option<u64>,
    pub declared_buffer_size: usize,
    pub message_bytes: usize,
    pub write_index: Option<usize>,
    pub lines: Vec<String>,
    pub line_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover the circular XNU kernel message buffer using the exact-banner ISF.
pub fn scan_macos_dmesg(
    image: &MemoryImage,
    max_lines: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosDmesgResult> {
    let max_lines = max_lines.clamp(1, MAX_LINES);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.clone(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(empty_result(
            process_scan.status,
            process_scan.kernel_banner,
            max_lines,
            process_scan.limitations,
        ));
    };

    let isf = load_isf(Path::new(&symbol_source))?;
    let fields = match isf.pointer("/user_types/msgbuf/fields") {
        Some(fields) => fields,
        None => {
            return Ok(incomplete_result(
                process_scan.kernel_banner,
                Some(symbol_source),
                max_lines,
                "ISF does not describe the XNU msgbuf structure".into(),
            ));
        }
    };
    let field_offset = |name: &str| -> Result<u64> {
        fields
            .get(name)
            .and_then(|field| field.get("offset"))
            .and_then(Value::as_u64)
            .with_context(|| format!("ISF does not describe msgbuf.{name}"))
    };
    let (size_offset, index_offset, buffer_offset, msgbuf_size, symbol_address) =
        match (|| -> Result<_> {
            let size_offset = field_offset("msg_size")?;
            let index_offset = field_offset("msg_bufx")?;
            let buffer_offset = field_offset("msg_bufc")?;
            let msgbuf_size = isf
                .pointer("/user_types/msgbuf/size")
                .and_then(Value::as_u64)
                .context("ISF does not provide the XNU msgbuf structure size")?;
            if size_offset
                .checked_add(4)
                .is_none_or(|end| end > msgbuf_size)
                || index_offset
                    .checked_add(4)
                    .is_none_or(|end| end > msgbuf_size)
                || buffer_offset
                    .checked_add(8)
                    .is_none_or(|end| end > msgbuf_size)
            {
                anyhow::bail!("ISF msgbuf fields exceed the declared structure size");
            }
            let symbol_address = isf
                .pointer("/symbols/msgbufp/address")
                .and_then(Value::as_u64)
                .context("ISF does not contain the msgbufp symbol")?
                .checked_add(slide)
                .context("slid msgbufp symbol address overflows")?;
            Ok((
                size_offset,
                index_offset,
                buffer_offset,
                msgbuf_size,
                symbol_address,
            ))
        })() {
            Ok(layout) => layout,
            Err(error) => {
                return Ok(incomplete_result(
                    process_scan.kernel_banner,
                    Some(symbol_source),
                    max_lines,
                    format!("cannot resolve the XNU message-buffer layout: {error:#}"),
                ));
            }
        };
    let msgbuf = match read_virtual_u64(image, kernel_root, symbol_address) {
        Ok(value) => value,
        Err(error) => {
            return Ok(incomplete_result(
                process_scan.kernel_banner,
                Some(symbol_source),
                max_lines,
                format!("cannot read the kernel msgbufp pointer: {error:#}"),
            ));
        }
    };
    if msgbuf == 0 {
        return Ok(incomplete_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            max_lines,
            "kernel msgbufp is null".into(),
        ));
    }
    if msgbuf.checked_add(msgbuf_size).is_none() {
        return Ok(incomplete_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            max_lines,
            "kernel msgbuf address plus structure size overflows".into(),
        ));
    }

    let size_address = msgbuf + size_offset;
    let index_address = msgbuf + index_offset;
    let buffer_field_address = msgbuf + buffer_offset;
    let declared_size = match read_virtual_u32(image, kernel_root, size_address) {
        Ok(size) => size as i32,
        Err(error) => {
            return Ok(incomplete_result(
                process_scan.kernel_banner,
                Some(symbol_source),
                max_lines,
                format!("cannot read msgbuf.msg_size: {error:#}"),
            ));
        }
    };
    if declared_size <= 0 || declared_size as usize > MAX_BUFFER_BYTES {
        return Ok(incomplete_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            max_lines,
            format!(
                "msgbuf.msg_size value {declared_size} is outside the supported 1..={MAX_BUFFER_BYTES} byte range"
            ),
        ));
    }
    let write_index = match read_virtual_u32(image, kernel_root, index_address) {
        Ok(index) => index as i32,
        Err(error) => {
            return Ok(incomplete_result(
                process_scan.kernel_banner,
                Some(symbol_source),
                max_lines,
                format!("cannot read msgbuf.msg_bufx: {error:#}"),
            ));
        }
    };
    let buffer_address = match read_virtual_u64(image, kernel_root, buffer_field_address) {
        Ok(address) => address,
        Err(error) => {
            return Ok(incomplete_result(
                process_scan.kernel_banner,
                Some(symbol_source),
                max_lines,
                format!("cannot read msgbuf.msg_bufc: {error:#}"),
            ));
        }
    };
    if buffer_address == 0 {
        return Ok(incomplete_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            max_lines,
            "msgbuf.msg_bufc is null".into(),
        ));
    }
    let mut bytes =
        match read_virtual_bytes(image, kernel_root, buffer_address, declared_size as usize) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Ok(incomplete_result(
                    process_scan.kernel_banner,
                    Some(symbol_source),
                    max_lines,
                    format!("cannot read the XNU msgbuf circular buffer: {error:#}"),
                ));
            }
        };
    if let Some(terminator) = bytes.iter().position(|byte| *byte == 0) {
        bytes.truncate(terminator);
    }

    let mut limitations = process_scan.limitations;
    let mut index_adjusted = false;
    let index = if write_index < 0 || write_index as usize > declared_size as usize {
        index_adjusted = true;
        limitations.push(format!(
            "msgbuf.msg_bufx value {write_index} is outside the declared ring; MAE used offset zero, matching Volatility's fallback"
        ));
        0
    } else {
        if write_index as usize > bytes.len() {
            index_adjusted = true;
            limitations.push(format!(
                "msgbuf.msg_bufx value {write_index} exceeds the readable NUL-terminated buffer length {}; MAE used its end",
                bytes.len()
            ));
        }
        (write_index as usize).min(bytes.len())
    };
    let mut ordered = Vec::with_capacity(bytes.len());
    ordered.extend_from_slice(&bytes[index..]);
    ordered.extend_from_slice(&bytes[..index]);
    let lines: Vec<String> = ordered
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    let line_count = lines.len();
    let truncated = line_count > max_lines;
    let lines: Vec<String> = lines.into_iter().take(max_lines).collect();
    if truncated {
        limitations.push(format!(
            "result limit {max_lines} truncated the kernel log lines"
        ));
    }
    if process_scan.status != "complete" {
        limitations.push(format!(
            "the supporting macOS kernel/process walk reported status={}",
            process_scan.status
        ));
    }
    let status = if process_scan.status == "complete" && !truncated && !index_adjusted {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosDmesgResult {
        extractor: "macos_dmesg",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        message_buffer_address: Some(buffer_address),
        declared_buffer_size: declared_size as usize,
        message_bytes: bytes.len(),
        write_index: Some(index),
        lines,
        line_count,
        result_limit: max_lines,
        truncated,
        completed_checks: vec![
            "selected the ISF whose embedded Darwin banner exactly matches the image".into(),
            "resolved msgbufp and msgbuf field offsets from the matching ISF".into(),
            "read and rotated the bounded XNU circular message buffer at msg_bufx".into(),
        ],
        limitations,
    })
}

fn empty_result(
    status: &'static str,
    kernel_banner: Option<String>,
    result_limit: usize,
    limitations: Vec<String>,
) -> MacosDmesgResult {
    MacosDmesgResult {
        extractor: "macos_dmesg",
        status,
        kernel_banner,
        symbol_source: None,
        message_buffer_address: None,
        declared_buffer_size: 0,
        message_bytes: 0,
        write_index: None,
        lines: Vec::new(),
        line_count: 0,
        result_limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations,
    }
}

fn incomplete_result(
    kernel_banner: Option<String>,
    symbol_source: Option<String>,
    result_limit: usize,
    diagnostic: String,
) -> MacosDmesgResult {
    MacosDmesgResult {
        extractor: "macos_dmesg",
        status: "incomplete",
        kernel_banner,
        symbol_source,
        message_buffer_address: None,
        declared_buffer_size: 0,
        message_bytes: 0,
        write_index: None,
        lines: Vec::new(),
        line_count: 0,
        result_limit,
        truncated: false,
        completed_checks: vec!["selected and opened the matching Darwin ISF".into()],
        limitations: vec![diagnostic],
    }
}
