use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::scan_windows_processes;
use crate::windows_symbols::read_windows_pdb_symbol_rva;
use crate::x86_paging::read_virtual_range_windows_x86_64;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsObHeaderCookieResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub cookie_address: Option<u64>,
    pub cookie: Option<u8>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Read the Windows Object Manager header cookie using the image-matched PDB.
pub fn scan_windows_ob_header_cookie(image: &MemoryImage) -> Result<WindowsObHeaderCookieResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let mut diagnostics = Vec::new();
    let Some(symbol_source) = processes.symbol_source.as_deref() else {
        diagnostics.push("a matching AMD64 kernel PDB was not selected".into());
        return Ok(incomplete_result(&processes, diagnostics));
    };
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        diagnostics.push("the System process directory table base is unavailable".into());
        return Ok(incomplete_result(&processes, diagnostics));
    };
    let pdb_path = Path::new(symbol_source);
    let Some(cookie_rva) = read_windows_pdb_symbol_rva(pdb_path, "ObHeaderCookie")? else {
        diagnostics.push("the matching kernel PDB has no ObHeaderCookie symbol".into());
        return Ok(incomplete_result(&processes, diagnostics));
    };
    let Some(kernel_base) = crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol(
        image,
        symbol_source,
        system_dtb,
    )?
    else {
        diagnostics.push("the PDB-matched kernel base could not be validated in the image".into());
        return Ok(incomplete_result(&processes, diagnostics));
    };
    let Some(cookie_address) = kernel_base.checked_add(u64::from(cookie_rva)) else {
        diagnostics.push("ObHeaderCookie address overflowed".into());
        return Ok(incomplete_result(&processes, diagnostics));
    };
    let cookie = read_virtual_range_windows_x86_64(image, system_dtb, cookie_address, 1)
        .ok()
        .and_then(|bytes| bytes.first().copied());
    if cookie.is_none() {
        diagnostics.push("ObHeaderCookie is not readable through System page tables".into());
        return Ok(incomplete_result(&processes, diagnostics));
    }
    Ok(WindowsObHeaderCookieResult {
        extractor: "windows_ob_header_cookie",
        status: "found",
        selected_layout: processes.selected_layout,
        symbol_source: Some(symbol_source.to_string()),
        kernel_base: Some(kernel_base),
        cookie_address: Some(cookie_address),
        cookie,
        diagnostics,
        limitations: vec![
            "Requires an identity-matched AMD64 kernel PDB with an ObHeaderCookie symbol and readable System page tables.",
            "The cookie value alone does not validate object headers or object-type indices.",
            "Broader architecture/layout coverage and image comparison with Volatility 2 remain pending.",
        ],
    })
}

fn incomplete_result(
    processes: &crate::windows_processes::WindowsProcessResult,
    diagnostics: Vec<String>,
) -> WindowsObHeaderCookieResult {
    WindowsObHeaderCookieResult {
        extractor: "windows_ob_header_cookie",
        status: "incomplete",
        selected_layout: processes.selected_layout,
        symbol_source: processes.symbol_source.clone(),
        kernel_base: None,
        cookie_address: None,
        cookie: None,
        diagnostics,
        limitations: vec![
            "Requires an identity-matched AMD64 kernel PDB with an ObHeaderCookie symbol and readable System page tables.",
            "The cookie value alone does not validate object headers or object-type indices.",
            "Broader architecture/layout coverage and image comparison with Volatility 2 remain pending.",
        ],
    }
}
