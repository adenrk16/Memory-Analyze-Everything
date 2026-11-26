use anyhow::{Context, Result, bail};
use std::io::{self, Write};

use crate::image::{ImageFormat, MemoryImage};

const MAX_COMMAND_BYTES: usize = 4096;
const MAX_READ_BYTES: usize = 4096;
const MAX_SEARCH_BYTES: usize = 512 * 1024 * 1024;
const MAX_STRING_SCAN_BYTES: usize = 1024 * 1024;

/// Start MAE's bounded physical-image inspection shell.
///
/// This supplies the interactive read/inspect loop shared by the legacy
/// Volatility shells. OS virtual-address translation and Python object access
/// are deliberately not implied by this raw-layer interface.
pub fn run_volshell(image: &MemoryImage) -> Result<()> {
    let stdin = io::stdin();
    let mut input = String::new();
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "MAE memory shell ({:?}, {} bytes)",
        image.format(),
        image.len()
    )?;
    writeln!(stdout, "Type 'help' for commands; 'quit' exits.")?;
    loop {
        write!(stdout, "mae> ")?;
        stdout.flush()?;
        input.clear();
        if stdin.read_line(&mut input)? == 0 {
            break;
        }
        if input.len() > MAX_COMMAND_BYTES {
            writeln!(
                stdout,
                "Command exceeds the {MAX_COMMAND_BYTES}-byte limit."
            )?;
            continue;
        }
        let parts = input.split_whitespace().collect::<Vec<_>>();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "quit" | "exit" | "q" => break,
            "help" | "?" => print_help(&mut stdout)?,
            "info" => print_info(image, &mut stdout)?,
            "read" if parts.len() == 3 => {
                let offset = parse_number(parts[1])?;
                let length = parse_length(parts[2], MAX_READ_BYTES)?;
                match image.read_file_range(offset, length) {
                    Ok(bytes) => print_hexdump(&mut stdout, offset, bytes)?,
                    Err(error) => writeln!(stdout, "Read failed: {error:#}")?,
                }
            }
            "physical" if parts.len() == 3 => {
                let address = parse_number(parts[1])?;
                let length = parse_length(parts[2], MAX_READ_BYTES)?;
                match image.read_physical_range(address, length) {
                    Ok(bytes) => print_hexdump(&mut stdout, address, &bytes)?,
                    Err(error) => writeln!(stdout, "Physical read failed: {error:#}")?,
                }
            }
            "virtual" if parts.len() == 4 => {
                let result = (|| -> Result<(u64, Vec<u8>)> {
                    let root = parse_number(parts[1])?;
                    let address = parse_number(parts[2])?;
                    let length = parse_length(parts[3], MAX_READ_BYTES)?;
                    let bytes =
                        crate::x86_paging::read_virtual_range_x86_64(image, root, address, length)?;
                    Ok((address, bytes))
                })();
                match result {
                    Ok((address, bytes)) => print_hexdump(&mut stdout, address, &bytes)?,
                    Err(error) => writeln!(stdout, "Virtual read failed: {error:#}")?,
                }
            }
            "strings" if parts.len() == 3 => {
                let offset = parse_number(parts[1])?;
                let length = parse_length(parts[2], MAX_STRING_SCAN_BYTES)?;
                match image.read_file_range(offset, length) {
                    Ok(bytes) => print_strings(&mut stdout, offset, bytes)?,
                    Err(error) => writeln!(stdout, "Read failed: {error:#}")?,
                }
            }
            "search" if parts.len() == 2 => {
                let pattern = parse_hex(parts[1])?;
                if pattern.is_empty() || pattern.len() > 256 {
                    writeln!(stdout, "Search pattern must contain 1 to 256 bytes.")?;
                } else if image.len() > MAX_SEARCH_BYTES as u64 {
                    writeln!(
                        stdout,
                        "Image exceeds the {} MiB interactive search limit; use the dedicated scanner commands.",
                        MAX_SEARCH_BYTES / (1024 * 1024)
                    )?;
                } else {
                    let matches = image
                        .bytes()
                        .windows(pattern.len())
                        .enumerate()
                        .filter_map(|(offset, bytes)| (bytes == pattern).then_some(offset))
                        .take(1000)
                        .collect::<Vec<_>>();
                    if matches.is_empty() {
                        writeln!(stdout, "No matches.")?;
                    } else {
                        for offset in matches {
                            writeln!(stdout, "0x{offset:016x}")?;
                        }
                    }
                }
            }
            _ => writeln!(stdout, "Unknown command or arguments; type 'help'.")?,
        }
    }
    Ok(())
}

fn print_help(out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "info                              Show format and mapped physical ranges"
    )?;
    writeln!(
        out,
        "read <file-offset> <length>       Read image-file bytes (up to 4096)"
    )?;
    writeln!(
        out,
        "physical <address> <length>       Read mapped physical memory (up to 4096)"
    )?;
    writeln!(
        out,
        "virtual <root> <address> <length> Read x86_64 four-level virtual memory (up to 4096)"
    )?;
    writeln!(
        out,
        "strings <file-offset> <length>    Find printable ASCII strings (up to 1 MiB)"
    )?;
    writeln!(
        out,
        "search <hex-bytes>                Search the image (up to 512 MiB, 1000 results)"
    )?;
    writeln!(out, "quit                              Exit the shell")?;
    writeln!(
        out,
        "Addresses accept decimal or 0x-prefixed hexadecimal; virtual reads need a physical PML4 root."
    )?;
    Ok(())
}

fn print_info(image: &MemoryImage, out: &mut impl Write) -> Result<()> {
    writeln!(out, "Image: {}", image.path().display())?;
    writeln!(
        out,
        "Format: {:?}; size: {} bytes",
        image.format(),
        image.len()
    )?;
    if image.memory_regions().is_empty() {
        writeln!(
            out,
            "No physical mapping is available; read/search use file offsets."
        )?;
    } else {
        for region in image.memory_regions() {
            writeln!(
                out,
                "Physical 0x{:x}-0x{:x} -> file 0x{:x}",
                region.physical_start,
                region.physical_start.saturating_add(region.length),
                region.file_offset
            )?;
        }
    }
    for evidence in image.format_evidence() {
        writeln!(out, "Evidence: {evidence}")?;
    }
    if image.format() == ImageFormat::WindowsCrashDump {
        if let Some(info) = image.windows_crash_dump_info() {
            writeln!(
                out,
                "Windows dump: {} {}.{}; DTB 0x{:x}; KDBG 0x{:x}",
                info.architecture,
                info.major_version,
                info.minor_version,
                info.directory_table_base,
                info.debugger_data_block
            )?;
        }
    }
    Ok(())
}

fn print_hexdump(out: &mut impl Write, address: u64, bytes: &[u8]) -> Result<()> {
    for (line, chunk) in bytes.chunks(16).enumerate() {
        let base = address
            .checked_add((line * 16) as u64)
            .context("hexdump address overflow")?;
        write!(out, "0x{base:016x}  ")?;
        for index in 0..16 {
            if let Some(byte) = chunk.get(index) {
                write!(out, "{byte:02x} ")?;
            } else {
                write!(out, "   ")?;
            }
        }
        write!(out, " |")?;
        for byte in chunk {
            write!(
                out,
                "{}",
                if byte.is_ascii_graphic() || *byte == b' ' {
                    *byte as char
                } else {
                    '.'
                }
            )?;
        }
        writeln!(out, "|")?;
    }
    Ok(())
}

fn print_strings(out: &mut impl Write, base: u64, bytes: &[u8]) -> Result<()> {
    let mut start = None;
    for (index, byte) in bytes.iter().copied().chain(std::iter::once(0)).enumerate() {
        if byte.is_ascii_graphic() || byte == b' ' {
            start.get_or_insert(index);
        } else if let Some(begin) = start.take() {
            if index - begin >= 4 {
                let address = base
                    .checked_add(begin as u64)
                    .context("string address overflow")?;
                let value = String::from_utf8_lossy(&bytes[begin..index]);
                writeln!(out, "0x{address:016x}  {value}")?;
            }
        }
    }
    Ok(())
}

fn parse_number(value: &str) -> Result<u64> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Ok(u64::from_str_radix(hex, 16).context("invalid hexadecimal address")?)
    } else {
        Ok(value.parse().context("invalid decimal address")?)
    }
}

fn parse_length(value: &str, maximum: usize) -> Result<usize> {
    let length = usize::try_from(parse_number(value)?).context("length exceeds host limits")?;
    if length > maximum {
        bail!("length exceeds the {maximum}-byte command limit");
    }
    Ok(length)
}

fn parse_hex(value: &str) -> Result<Vec<u8>> {
    let compact = value.replace([' ', ':', '-'], "");
    if compact.len() % 2 != 0 {
        bail!("hex pattern must contain complete bytes");
    }
    (0..compact.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&compact[index..index + 2], 16).context("invalid hex pattern")
        })
        .collect()
}
