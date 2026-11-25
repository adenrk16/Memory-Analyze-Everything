use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;

const BUFFER_POINTER_START: u16 = 0x1e;
const BUFFER_POINTER_END: u16 = 0x3e;
const BUFFER_BYTES: usize = 32;
const KEYBOARD_STATE_ADDRESS: u64 = 0x417;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsBiosKey {
    pub index: usize,
    pub ascii_code: u8,
    pub character: char,
    pub scan_code: u8,
    pub physical_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsBiosKeyboardResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub physical_state_address: u64,
    pub shift_flags: [u8; 3],
    pub read_pointer: Option<u16>,
    pub write_pointer: Option<u16>,
    pub keys: Vec<WindowsBiosKey>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover queued key events from the legacy PC BIOS keyboard ring buffer.
pub fn scan_windows_bios_keyboard(image: &MemoryImage) -> Result<WindowsBiosKeyboardResult> {
    let limitations = vec![
        "Reads only the legacy physical BIOS Data Area keyboard ring buffer; it does not recover Windows keyboard events or keystrokes already consumed by firmware/OS code.",
        "The buffer is normally absent or unused on modern UEFI-only systems and virtual machines that do not preserve real-mode BIOS memory.",
    ];
    let bytes = match image.read_physical_range(KEYBOARD_STATE_ADDRESS, 3 + 4 + BUFFER_BYTES) {
        Ok(bytes) if bytes.len() == 3 + 4 + BUFFER_BYTES => bytes,
        Ok(_) => {
            return Ok(incomplete_result(
                [0; 3],
                None,
                None,
                vec!["BIOS keyboard state read returned a short range".into()],
                limitations,
            ));
        }
        Err(error) => {
            return Ok(incomplete_result(
                [0; 3],
                None,
                None,
                vec![format!("BIOS keyboard state is unavailable: {error:#}")],
                limitations,
            ));
        }
    };
    let shift_flags = [bytes[0], bytes[1], bytes[2]];
    let read_pointer = u16::from_le_bytes([bytes[3], bytes[4]]);
    let write_pointer = u16::from_le_bytes([bytes[5], bytes[6]]);
    if !valid_buffer_pointer(read_pointer) || !valid_buffer_pointer(write_pointer) {
        return Ok(incomplete_result(
            shift_flags,
            Some(read_pointer),
            Some(write_pointer),
            vec![format!(
                "keyboard ring pointers are invalid: head=0x{read_pointer:04x}, tail=0x{write_pointer:04x}"
            )],
            limitations,
        ));
    }

    let mut keys = Vec::new();
    let mut pointer = read_pointer;
    while pointer != write_pointer && keys.len() < BUFFER_BYTES / 2 {
        let offset = usize::from(pointer - BUFFER_POINTER_START);
        let Some(pair) = bytes.get(7 + offset..7 + offset + 2) else {
            return Ok(incomplete_result(
                shift_flags,
                Some(read_pointer),
                Some(write_pointer),
                vec!["keyboard ring pointer resolved outside the captured buffer".into()],
                limitations,
            ));
        };
        keys.push(WindowsBiosKey {
            index: keys.len(),
            ascii_code: pair[0],
            character: printable_character(pair[0]),
            scan_code: pair[1],
            physical_address: KEYBOARD_STATE_ADDRESS + 7 + offset as u64,
        });
        pointer = next_buffer_pointer(pointer);
    }

    let status = if pointer == write_pointer {
        if keys.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        }
    } else {
        "incomplete"
    };
    let diagnostics = if status == "incomplete" {
        vec!["keyboard ring did not reach its tail within the 16-key buffer bound".into()]
    } else {
        Vec::new()
    };
    Ok(WindowsBiosKeyboardResult {
        extractor: "windows_bioskbd",
        status,
        physical_state_address: KEYBOARD_STATE_ADDRESS,
        shift_flags,
        read_pointer: Some(read_pointer),
        write_pointer: Some(write_pointer),
        keys,
        diagnostics,
        limitations,
    })
}

fn valid_buffer_pointer(pointer: u16) -> bool {
    (BUFFER_POINTER_START..BUFFER_POINTER_END).contains(&pointer)
        && (pointer - BUFFER_POINTER_START).is_multiple_of(2)
}

fn next_buffer_pointer(pointer: u16) -> u16 {
    if pointer + 2 >= BUFFER_POINTER_END {
        BUFFER_POINTER_START
    } else {
        pointer + 2
    }
}

fn printable_character(byte: u8) -> char {
    if (0x20..=0x7e).contains(&byte) {
        char::from(byte)
    } else {
        '.'
    }
}

fn incomplete_result(
    shift_flags: [u8; 3],
    read_pointer: Option<u16>,
    write_pointer: Option<u16>,
    diagnostics: Vec<String>,
    limitations: Vec<&'static str>,
) -> WindowsBiosKeyboardResult {
    WindowsBiosKeyboardResult {
        extractor: "windows_bioskbd",
        status: "incomplete",
        physical_state_address: KEYBOARD_STATE_ADDRESS,
        shift_flags,
        read_pointer,
        write_pointer,
        keys: Vec::new(),
        diagnostics,
        limitations,
    }
}
