//! Read a canonical line from the controlling terminal. Keep the echo
//! setting and signal dispositions scoped to the prompt, including errors.
use super::{result, sigreturn, syscall, File, Result, NOCTTY, RDWR};

const TCGETS: usize = 0x5401;
const TCSETSF: usize = 0x5404;
const ICANON: u32 = 2;
const ECHO: u32 = 8;
const ECHONL: u32 = 64;
const SIGNALS: [usize; 5] = [2, 3, 20, 1, 15]; // INT, QUIT, TSTP, HUP, TERM

// NeoOS private tty ioctls. The argument is a scalar, never a pointer.
fn sudo_stamp(op: usize, account: usize) -> Result<usize> {
    let tty = File::open(c"/dev/tty", RDWR | NOCTTY)?;
    result(unsafe { syscall(16, tty.0, op, account, 0) })
}

pub fn sudo_age(account: usize) -> Result<usize> {
    sudo_stamp(0x4e01, account)
}

pub fn remember_sudo(account: usize) -> Result<()> {
    sudo_stamp(0x4e02, account).map(drop)
}

pub fn forget_sudo() -> Result<()> {
    sudo_stamp(0x4e03, 0).map(drop)
}

type Action = [usize; 4];
type Termios = [u32; 9];

extern "C" fn interrupt(_: usize) {}

struct Prompt {
    tty: File,
    original: Termios,
    saved: [Action; 5],
    installed: usize,
}

impl Prompt {
    fn open(echo: bool) -> Result<Self> {
        let tty = File::open(c"/dev/tty", RDWR | NOCTTY)?;
        let mut original = [0; 9];
        result(unsafe { syscall(16, tty.0, TCGETS, original.as_mut_ptr() as usize, 0) })?;
        let mut this = Self {
            tty,
            original,
            saved: [[0; 4]; 5],
            installed: 0,
        };
        const SA_RESTORER: usize = 0x04000000;
        let action = [
            interrupt as *const () as usize,
            SA_RESTORER,
            sigreturn as *const () as usize,
            0,
        ];
        for (index, sig) in SIGNALS.iter().enumerate() {
            result(unsafe {
                syscall(
                    13,
                    *sig,
                    action.as_ptr() as usize,
                    this.saved[index].as_mut_ptr() as usize,
                    8,
                )
            })?;
            this.installed += 1;
        }
        let mut mode = original;
        mode[3] |= ICANON;
        if echo {
            mode[3] |= ECHO;
        } else {
            mode[3] &= !(ECHO | ECHONL);
        }
        this.set_mode(&mode)?;
        Ok(this)
    }

    fn set_mode(&self, mode: &Termios) -> Result<()> {
        result(unsafe { syscall(16, self.tty.0, TCSETSF, mode.as_ptr() as usize, 0) }).map(drop)
    }

    fn restore(&mut self) -> Result<()> {
        self.set_mode(&self.original)?;
        while self.installed > 0 {
            let i = self.installed - 1;
            result(unsafe { syscall(13, SIGNALS[i], self.saved[i].as_ptr() as usize, 0, 8) })?;
            self.installed = i;
        }
        Ok(())
    }
}

impl Drop for Prompt {
    fn drop(&mut self) {
        if self.installed != 0 {
            let _ = self.restore();
        }
    }
}

pub fn prompt(text: &str, buf: &mut [u8], echo: bool) -> Result<usize> {
    let mut prompt = Prompt::open(echo)?;
    prompt.tty.write_all(text.as_bytes())?;
    let n = prompt.tty.read(buf);
    prompt.restore()?;
    if !echo {
        prompt.tty.write_all(b"\n")?;
    }
    let n = n?;
    if n == 0 {
        return Err(super::EIO);
    }
    if n < 2 || buf[n - 1] != b'\n' || buf[..n - 1].contains(&0) {
        return Err(22);
    }
    Ok(n - 1)
}
