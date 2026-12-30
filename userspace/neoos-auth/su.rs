use super::{accounts, password, shell, Result};
use neoos_libc as sys;

pub fn run(args: &[&str]) -> Result<usize> {
    let mut name = None;
    let mut command = None;
    let mut login = false;
    let usage = "usage: su [-] [user] [-c command]";
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            "-" | "-l" => login = true,
            "-c" if command.is_none() => command = Some(args.next().ok_or(usage)?),
            s if !s.starts_with('-') && name.is_none() => name = Some(s),
            _ => return Err(usage),
        }
    }
    let user = accounts::by_name(name.unwrap_or("root"))?.ok_or("su: unknown account")?;
    if sys::uid() != 0 && !password::authenticate(Some(&user), "[su] Password: ", false)? {
        sys::delay();
        return Err("su: authentication failed");
    }
    shell(&user, login, command)
}
