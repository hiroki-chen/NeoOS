use super::{accounts, password, shell, Result};
use neoos_libc as sys;

pub fn run() -> Result<usize> {
    if sys::uid() != 0 || sys::ppid() != 1 {
        return Err("login: only init may start console login");
    }
    if accounts::first_boot()? {
        sys::log("First boot. Set a root password before signing in.\n");
        password::passwd(&["root"])?;
    }
    let mut line = [0; 256];
    let Ok(len) = sys::tty::prompt("NeoOS login: ", &mut line, true) else {
        return Ok(1);
    };
    let name = core::str::from_utf8(&line[..len]).unwrap_or_default();
    let account = accounts::by_name(name)?;
    if !password::authenticate(account.as_ref(), "Password: ", true)? {
        return Err("Login incorrect");
    }
    shell(&account.ok_or("Login incorrect")?, true, None)
}
