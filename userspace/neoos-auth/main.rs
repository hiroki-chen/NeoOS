//! The immutable, multi-call account program. argv[0] selects an operation,
//! never an identity. The kernel supplies the real and effective user IDs.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

extern crate alloc;
use accounts::Account;
use alloc::{ffi::CString, format, string::String, vec::Vec};
use core::{ffi::CStr, ptr};
use neoos_libc as sys;

mod accounts;
mod arena;
mod login;
mod password;
#[cfg(not(test))]
mod runtime;
mod su;
mod sudo;

type Result<T> = core::result::Result<T, &'static str>;
// Prefer the full tools in /usr/bin over BusyBox applets. Keep locally
// installed commands out of sudo's search path and sanitized environment.
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
const BASH: &str = "/bin/bash";

fn dispatch(args: &[&str]) -> Result<usize> {
    let (program, args) = args.split_first().ok_or("missing program name")?;
    if sys::euid() != 0 {
        return Err("sudo: trusted helper unavailable");
    }
    sys::prepare_stdio().map_err(|_| "cannot initialize standard descriptors")?;
    accounts::check_paths()?;
    match program.rsplit('/').next() {
        Some("login") => login::run(),
        Some("su") => su::run(args),
        Some("passwd") => password::passwd(args),
        Some("sudo") => sudo::run(args),
        _ => Err("unknown account program"),
    }
}

fn cstring(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| "invalid string")
}

struct Environment(Vec<String>);

impl Environment {
    fn new(name: &str, home: &str, shell: &str, path: &str) -> Self {
        let mut vars = alloc::vec![
            format!("PATH={path}"),
            format!("HOME={home}"),
            format!("USER={name}"),
            format!("LOGNAME={name}"),
            format!("SHELL={shell}"),
            "TERM=xterm-256color".into(),
        ];
        if shell == BASH {
            vars.push(r"PS1=\w \$ ".into());
        }
        Self(vars)
    }

    fn login(user: &Account) -> Self {
        Self::new(
            &user.name,
            &user.home,
            &user.shell,
            &format!("{SYSTEM_PATH}:/usr/local/bin"),
        )
    }

    fn sudo(shell: &str) -> Self {
        Self::new("root", "/root", shell, SYSTEM_PATH)
    }
}

// Build null-terminated arrays without accepting inherited PATH or environment.
fn exec(path: &str, args: &[&str], env: Environment, search: bool) -> Result<usize> {
    let args = args
        .iter()
        .map(|s| cstring(s))
        .collect::<Result<Vec<_>>>()?;
    let vars = env
        .0
        .iter()
        .map(|s| cstring(s))
        .collect::<Result<Vec<_>>>()?;
    let pointers = |list: &[CString]| {
        list.iter()
            .map(|s| s.as_ptr())
            .chain([ptr::null()])
            .collect::<Vec<_>>()
    };
    let argv = pointers(&args);
    let envp = pointers(&vars);
    // SAFETY: both vectors and their string storage live until execve returns.
    let attempt = |path: &CStr| unsafe { sys::execve(path, argv.as_ptr(), envp.as_ptr()) };
    let mut error = sys::ENOENT;
    if search && !path.contains('/') {
        for dir in SYSTEM_PATH.split(':') {
            let candidate = cstring(&format!("{dir}/{path}"))?;
            match attempt(&candidate) {
                sys::ENOENT | sys::ENOTDIR => continue,
                sys::EACCES => error = sys::EACCES,
                e => {
                    error = e;
                    break;
                }
            }
        }
    } else {
        error = attempt(&cstring(path)?);
    }
    if error == sys::ENOENT {
        sys::log("command not found\n");
        Ok(127)
    } else {
        sys::log("cannot execute command\n");
        Ok(126)
    }
}

fn shell(user: &Account, login: bool, command: Option<&str>) -> Result<usize> {
    if !user.shell.starts_with('/') {
        return Err("su: invalid login shell");
    }
    let groups = accounts::group_ids(user)?;
    sys::set_credentials(user.uid, user.gid, &groups)
        .map_err(|_| "su: cannot switch credentials")?;
    if login {
        let home = cstring(&user.home)?;
        sys::chdir(&home).map_err(|_| "su: cannot enter home directory")?;
    }
    let name = user
        .shell
        .rsplit('/')
        .next()
        .ok_or("su: invalid login shell")?;
    let login_name = format!("-{name}");
    let mut args = alloc::vec![if login { login_name.as_str() } else { name }];
    if let Some(cmd) = command {
        args.extend(["-c", cmd]);
    }
    exec(&user.shell, &args, Environment::login(user), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_requires_an_applet_name() {
        assert_eq!(dispatch(&[]), Err("missing program name"));
    }

    #[test]
    fn bash_prompt_and_sudo_path_are_fixed() {
        let env = Environment::sudo(BASH);
        assert!(env.0.iter().any(|s| s == r"PS1=\w \$ "));
        assert!(env
            .0
            .iter()
            .any(|s| s == "PATH=/usr/bin:/bin:/usr/sbin:/sbin"));
        let ash = Environment::sudo("/bin/ash");
        assert!(!ash.0.iter().any(|s| s.starts_with("PS1=")));
    }
}
