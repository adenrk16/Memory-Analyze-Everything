use anyhow::{Context, Result};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_windows::{WindowsWindow, scan_windows_windows};

const MAX_DESKTOPS: usize = 4096;
const MAX_CANVAS_WIDTH: usize = 16_384;
const MAX_CANVAS_HEIGHT: usize = 16_384;
const MAX_CANVAS_PIXELS: usize = 16 * 1024 * 1024;
const MAX_WINDOWS_PER_DESKTOP: usize = 10_000;
const WS_VISIBLE: u32 = 0x1000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsScreenshot {
    pub session_id: u32,
    pub window_station: String,
    pub desktop: String,
    pub output_path: PathBuf,
    pub width: usize,
    pub height: usize,
    pub visible_windows: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsScreenshotResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub output_directory: PathBuf,
    pub desktop_count: usize,
    pub screenshots_written: usize,
    pub screenshots: Vec<WindowsScreenshot>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Render the recovered visible window layout for each supported desktop.
pub fn dump_windows_screenshots(
    image: &MemoryImage,
    output_directory: &Path,
    max_desktops: usize,
) -> Result<WindowsScreenshotResult> {
    let max_desktops = max_desktops.clamp(1, MAX_DESKTOPS);
    fs::create_dir_all(output_directory).with_context(|| {
        format!(
            "cannot create screenshot directory {}",
            output_directory.display()
        )
    })?;
    let windows = scan_windows_windows(image, 100_000)?;
    let mut groups = BTreeMap::<(u32, String, String), Vec<&WindowsWindow>>::new();
    for window in &windows.rows {
        groups
            .entry((
                window.session_id,
                window.window_station.clone(),
                window.desktop.clone(),
            ))
            .or_default()
            .push(window);
    }
    let mut truncated = windows.truncated || groups.len() > max_desktops;
    let mut screenshots = Vec::new();
    let mut diagnostics = windows.diagnostics.clone();
    for (desktop_index, ((session_id, station, desktop), rows)) in
        groups.into_iter().take(max_desktops).enumerate()
    {
        let desktop_window_count = rows.len();
        let visible = rows
            .into_iter()
            .filter(|window| window.style.is_some_and(|style| style & WS_VISIBLE != 0))
            .filter(|window| window.window_rect.is_some())
            .take(MAX_WINDOWS_PER_DESKTOP)
            .collect::<Vec<_>>();
        if desktop_window_count > MAX_WINDOWS_PER_DESKTOP {
            truncated = true;
            diagnostics.push(format!(
                "session {session_id} {station}\\{desktop} exceeded the per-desktop window bound"
            ));
        }
        if visible.is_empty() {
            screenshots.push(WindowsScreenshot {
                session_id,
                window_station: station,
                desktop,
                output_path: PathBuf::new(),
                width: 0,
                height: 0,
                visible_windows: 0,
                status: "unavailable",
                diagnostic: Some("desktop has no visible windows with recovered geometry".into()),
            });
            continue;
        }
        let rectangles = visible
            .iter()
            .filter_map(|window| window.window_rect.map(|rect| (window, rect)))
            .collect::<Vec<_>>();
        let min_x = rectangles
            .iter()
            .map(|(_, rect)| rect.left.min(0))
            .min()
            .unwrap_or(0);
        let min_y = rectangles
            .iter()
            .map(|(_, rect)| rect.top.min(0))
            .min()
            .unwrap_or(0);
        let max_x = rectangles
            .iter()
            .map(|(_, rect)| rect.right.max(0))
            .max()
            .unwrap_or(0);
        let max_y = rectangles
            .iter()
            .map(|(_, rect)| rect.bottom.max(0))
            .max()
            .unwrap_or(0);
        let width = (i64::from(max_x) - i64::from(min_x) + 1)
            .try_into()
            .unwrap_or(usize::MAX);
        let height = (i64::from(max_y) - i64::from(min_y) + 1)
            .try_into()
            .unwrap_or(usize::MAX);
        if width == 0
            || height == 0
            || width > MAX_CANVAS_WIDTH
            || height > MAX_CANVAS_HEIGHT
            || width
                .checked_mul(height)
                .is_none_or(|pixels| pixels > MAX_CANVAS_PIXELS)
        {
            screenshots.push(WindowsScreenshot {
                session_id,
                window_station: station,
                desktop,
                output_path: PathBuf::new(),
                width,
                height,
                visible_windows: visible.len(),
                status: "unavailable",
                diagnostic: Some("desktop dimensions exceed the configured image bounds".into()),
            });
            continue;
        }
        let mut canvas = vec![255u8; width * height * 3];
        for (window, rect) in &rectangles {
            let x = (i64::from(rect.left) - i64::from(min_x)) as usize;
            let y = (i64::from(rect.top) - i64::from(min_y)) as usize;
            let right = (i64::from(rect.right) - i64::from(min_x)) as usize;
            let bottom = (i64::from(rect.bottom) - i64::from(min_y)) as usize;
            draw_rectangle(&mut canvas, width, height, x, y, right, bottom);
            if let Some(client) = window.client_rect {
                draw_rectangle(
                    &mut canvas,
                    width,
                    height,
                    clamp_coord(client.left, min_x, width),
                    clamp_coord(client.top, min_y, height),
                    clamp_coord(client.right, min_x, width),
                    clamp_coord(client.bottom, min_y, height),
                );
            }
            draw_text(
                &mut canvas,
                width,
                height,
                x.saturating_add(2),
                y,
                window.title.as_deref().unwrap_or(""),
            );
        }
        let filename = format!(
            "session_{session_id}_{desktop_index}.{}.{}.png",
            safe_component(&station),
            safe_component(&desktop)
        );
        let output_path = output_directory.join(filename);
        write_png(&output_path, width, height, &canvas)?;
        screenshots.push(WindowsScreenshot {
            session_id,
            window_station: station,
            desktop,
            output_path,
            width,
            height,
            visible_windows: visible.len(),
            status: "complete",
            diagnostic: None,
        });
    }
    if truncated {
        diagnostics.push(format!("Desktop count or window enumeration reached its configured bound ({max_desktops} desktops)."));
    }
    let incomplete = screenshots.iter().any(|result| result.status != "complete");
    let status = if windows.status == "blocked" {
        "blocked"
    } else if truncated || incomplete || windows.status == "incomplete" {
        "incomplete"
    } else if screenshots.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    Ok(WindowsScreenshotResult {
        extractor: "windows-screenshot",
        status,
        selected_layout: windows.selected_layout,
        output_directory: output_directory.to_path_buf(),
        desktop_count: screenshots.len(),
        screenshots_written: screenshots.iter().filter(|result| result.status == "complete").count(),
        screenshots,
        result_limit: max_desktops,
        truncated,
        diagnostics,
        completed_checks: vec![
            "Visible Windows desktop windows were drawn as labeled window and client rectangles and written as bounded RGB PNG images.".into(),
        ],
        limitations: vec![
            "This is Volatility's pseudo-screenshot layout, not recovered application framebuffer pixels. It draws only visible windows with readable geometry and recovered owner records.",
            "The initial path supports Windows 7 SP1 x64 and its identity-matched win32k PDB. Other Windows releases, all sessions, exact font rendering, and image comparison remain pending.",
        ].into_iter().map(str::to_string).collect(),
    })
}

fn clamp_coord(value: i32, origin: i32, extent: usize) -> usize {
    (i64::from(value) - i64::from(origin)).clamp(0, extent.saturating_sub(1) as i64) as usize
}

fn draw_rectangle(
    canvas: &mut [u8],
    width: usize,
    height: usize,
    left: usize,
    top: usize,
    right: usize,
    bottom: usize,
) {
    if width == 0 || height == 0 {
        return;
    }
    let right = right.min(width - 1);
    let bottom = bottom.min(height - 1);
    if left > right || top > bottom {
        return;
    }
    for x in left..=right {
        set_black(canvas, width, x, top);
        set_black(canvas, width, x, bottom);
    }
    for y in top..=bottom {
        set_black(canvas, width, left, y);
        set_black(canvas, width, right, y);
    }
}

fn draw_text(
    canvas: &mut [u8],
    width: usize,
    height: usize,
    mut left: usize,
    top: usize,
    text: &str,
) {
    let origin_left = left;
    let mut line_top = top;
    let mut character_count = 0usize;
    for (line_number, line) in text.lines().take(8).enumerate() {
        if line_number > 0 {
            left = origin_left;
            line_top = line_top.saturating_add(8);
        }
        for character in line.chars() {
            if character_count >= 384 {
                return;
            }
            character_count += 1;
            let glyph = glyph_5x7(character);
            for (row, bits) in glyph.iter().enumerate() {
                for column in 0..5 {
                    if bits & (1 << (4 - column)) != 0 {
                        set_black(
                            canvas,
                            width,
                            left.saturating_add(column),
                            line_top.saturating_add(row),
                        );
                    }
                }
            }
            left = left.saturating_add(6);
            if left >= width {
                break;
            }
        }
        if line_top >= height {
            break;
        }
    }
}

fn set_black(canvas: &mut [u8], width: usize, x: usize, y: usize) {
    let Some(offset) = y
        .checked_mul(width)
        .and_then(|row| row.checked_add(x))
        .and_then(|pixel| pixel.checked_mul(3))
    else {
        return;
    };
    if let Some(rgb) = canvas.get_mut(offset..offset + 3) {
        rgb.fill(0);
    }
}

fn glyph_5x7(character: char) -> [u8; 7] {
    match character.to_ascii_uppercase() {
        'A' => [14, 17, 17, 31, 17, 17, 17],
        'B' => [30, 17, 17, 30, 17, 17, 30],
        'C' => [14, 17, 16, 16, 16, 17, 14],
        'D' => [30, 17, 17, 17, 17, 17, 30],
        'E' => [31, 16, 16, 30, 16, 16, 31],
        'F' => [31, 16, 16, 30, 16, 16, 16],
        'G' => [14, 17, 16, 23, 17, 17, 15],
        'H' => [17, 17, 17, 31, 17, 17, 17],
        'I' => [14, 4, 4, 4, 4, 4, 14],
        'J' => [7, 2, 2, 2, 18, 18, 12],
        'K' => [17, 18, 20, 24, 20, 18, 17],
        'L' => [16, 16, 16, 16, 16, 16, 31],
        'M' => [17, 27, 21, 21, 17, 17, 17],
        'N' => [17, 25, 21, 19, 17, 17, 17],
        'O' => [14, 17, 17, 17, 17, 17, 14],
        'P' => [30, 17, 17, 30, 16, 16, 16],
        'Q' => [14, 17, 17, 17, 21, 18, 13],
        'R' => [30, 17, 17, 30, 20, 18, 17],
        'S' => [15, 16, 16, 14, 1, 1, 30],
        'T' => [31, 4, 4, 4, 4, 4, 4],
        'U' => [17, 17, 17, 17, 17, 17, 14],
        'V' => [17, 17, 17, 17, 17, 10, 4],
        'W' => [17, 17, 17, 21, 21, 21, 10],
        'X' => [17, 17, 10, 4, 10, 17, 17],
        'Y' => [17, 17, 10, 4, 4, 4, 4],
        'Z' => [31, 1, 2, 4, 8, 16, 31],
        '0' => [14, 17, 19, 21, 25, 17, 14],
        '1' => [4, 12, 4, 4, 4, 4, 14],
        '2' => [14, 17, 1, 2, 4, 8, 31],
        '3' => [30, 1, 1, 14, 1, 1, 30],
        '4' => [2, 6, 10, 18, 31, 2, 2],
        '5' => [31, 16, 16, 30, 1, 1, 30],
        '6' => [14, 16, 16, 30, 17, 17, 14],
        '7' => [31, 1, 2, 4, 8, 8, 8],
        '8' => [14, 17, 17, 14, 17, 17, 14],
        '9' => [14, 17, 17, 15, 1, 1, 14],
        '-' => [0, 0, 0, 31, 0, 0, 0],
        '_' => [0, 0, 0, 0, 0, 0, 31],
        '.' => [0, 0, 0, 0, 0, 12, 12],
        ':' => [0, 12, 12, 0, 12, 12, 0],
        '/' => [1, 2, 2, 4, 8, 8, 16],
        '\\' => [16, 8, 8, 4, 2, 2, 1],
        '(' => [2, 4, 8, 8, 8, 4, 2],
        ')' => [8, 4, 2, 2, 2, 4, 8],
        '!' => [4, 4, 4, 4, 4, 0, 4],
        '?' => [14, 17, 1, 2, 4, 0, 4],
        _ => [0, 0, 0, 0, 0, 0, 0],
    }
}

fn safe_component(value: &str) -> String {
    let output = value
        .chars()
        .take(80)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect::<String>();
    if output.is_empty() {
        "unknown".into()
    } else {
        output
    }
}

fn write_png(path: &Path, width: usize, height: usize, canvas: &[u8]) -> Result<()> {
    let stride = width.checked_mul(3).context("PNG row size overflows")?;
    anyhow::ensure!(
        canvas.len()
            == stride
                .checked_mul(height)
                .context("PNG pixel buffer size overflows")?,
        "PNG pixel buffer length mismatch"
    );
    let raw_len = stride
        .checked_add(1)
        .and_then(|row| row.checked_mul(height))
        .context("PNG scanline buffer size overflows")?;
    let mut raw = Vec::with_capacity(raw_len);
    for row in canvas.chunks_exact(stride) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw)?;
    let compressed = encoder.finish()?;
    let mut png = Vec::with_capacity(compressed.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut header = Vec::with_capacity(13);
    header.extend_from_slice(
        &u32::try_from(width)
            .context("PNG width exceeds 32 bits")?
            .to_be_bytes(),
    );
    header.extend_from_slice(
        &u32::try_from(height)
            .context("PNG height exceeds 32 bits")?
            .to_be_bytes(),
    );
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    write_chunk(&mut png, *b"IHDR", &header)?;
    write_chunk(&mut png, *b"IDAT", &compressed)?;
    write_chunk(&mut png, *b"IEND", &[])?;
    fs::write(path, png).with_context(|| format!("cannot write screenshot {}", path.display()))
}

fn write_chunk(output: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) -> Result<()> {
    output.extend_from_slice(
        &u32::try_from(data.len())
            .context("PNG chunk exceeds 32-bit length")?
            .to_be_bytes(),
    );
    output.extend_from_slice(&kind);
    output.extend_from_slice(data);
    let mut crc = crc32fast::Hasher::new();
    crc.update(&kind);
    crc.update(data);
    output.extend_from_slice(&crc.finalize().to_be_bytes());
    Ok(())
}
