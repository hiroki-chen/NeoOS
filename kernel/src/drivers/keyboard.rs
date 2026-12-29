//! A simple driver for handling PC keyboards, with both Scancode Set 1 (when running
//! on a PC) and Scancode Set 2 support (when reading a PS/2 keyboard output directly).

use alloc::sync::Arc;
use pc_keyboard::{
    layouts::Us104Key, DecodedKey, HandleControl, KeyCode, KeyState, Keyboard, ScancodeSet1,
};
use x86_64::instructions::port::Port;

use crate::{fs::devfs::tty::TTY, sync::mutex::SpinLockNoInterrupt as Mutex};

use super::{Driver, Type, DRIVERS, IRQ_MANAGER, KEYBOARD_UUID};

/// Represents an abstract "Keyboard".
pub struct SystemKeyboard {
    keyboard: Mutex<Keyboard<Us104Key, ScancodeSet1>>,
    controls: Mutex<u8>,
}

impl SystemKeyboard {
    pub fn new() -> Self {
        Self {
            controls: Mutex::new(0),
            keyboard: Mutex::new(Keyboard::new(HandleControl::MapLettersToUnicode)),
        }
    }

    pub fn handle_keys(&self, key: DecodedKey) {
        let mut buf = [0; 4];
        let input: &[u8] = match key {
            DecodedKey::RawKey(KeyCode::Home) => b"\x1b[H",
            DecodedKey::RawKey(KeyCode::End) => b"\x1b[F",
            DecodedKey::RawKey(KeyCode::Delete) => b"\x1b[3~",
            DecodedKey::RawKey(KeyCode::Backspace) => b"\x7f",
            DecodedKey::Unicode(c) => c.encode_utf8(&mut buf).as_bytes(),
            DecodedKey::RawKey(KeyCode::ArrowUp) => b"\x1b[A",
            DecodedKey::RawKey(KeyCode::ArrowDown) => b"\x1b[B",
            DecodedKey::RawKey(KeyCode::ArrowRight) => b"\x1b[C",
            DecodedKey::RawKey(KeyCode::ArrowLeft) => b"\x1b[D",
            _ => return,
        };
        TTY.receive(input);
    }
}

impl Driver for SystemKeyboard {
    /// Handles keyboard input events.
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        let mut keyboard = self.keyboard.lock();
        // The "8042" PS/2 Controller or its predecessors, dealing with keyboards and mice.
        let mut data_port = Port::<u8>::new(0x60);
        let mut st_port = Port::<u8>::new(0x64);

        let data = unsafe { st_port.read() };
        // Arrival.
        if data & 1 != 0 {
            let input = unsafe { data_port.read() };

            if let Ok(Some(e)) = keyboard.add_byte(input) {
                let code = e.code;
                if matches!(code, KeyCode::ControlLeft | KeyCode::ControlRight) {
                    let bit = if code == KeyCode::ControlLeft { 1 } else { 2 };
                    let mut ctrl = self.controls.lock();
                    if e.state == KeyState::Down {
                        *ctrl |= bit;
                    } else {
                        *ctrl &= !bit;
                    }
                }
                if let Some(key) = keyboard.process_keyevent(e) {
                    self.handle_keys(match code {
                        // The layout otherwise maps Delete to the terminal erase byte.
                        KeyCode::Delete | KeyCode::Backspace => DecodedKey::RawKey(code),
                        KeyCode::BackSlash if *self.controls.lock() != 0 => {
                            DecodedKey::Unicode('\x1c')
                        }
                        KeyCode::Enter | KeyCode::NumpadEnter => DecodedKey::Unicode('\r'),
                        _ => key,
                    });
                }
            }
        }

        true
    }

    fn ty(&self) -> Type {
        Type::Keyboard
    }

    fn uuid(&self) -> &'static str {
        KEYBOARD_UUID
    }
}

pub fn init_keyboard() {
    let keyboard = Arc::new(SystemKeyboard::new());
    DRIVERS.write().push(keyboard.clone());
    IRQ_MANAGER.write().register_irq(0x1, keyboard, false);
}
