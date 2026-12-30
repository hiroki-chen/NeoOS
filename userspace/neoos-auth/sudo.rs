use super::{accounts, exec, password, Environment, Result, BASH};
use neoos_libc as sys;

#[derive(Debug, PartialEq)]
enum Command<'a> {
    Shell,
    Run(&'a [&'a str]),
}

fn parse<'a>(args: &'a [&'a str]) -> Result<(bool, Command<'a>)> {
    let noninteractive = args.first() == Some(&"-n");
    let args = &args[usize::from(noninteractive)..];
    let command = match args {
        ["-s"] => Command::Shell,
        ["--", rest @ ..] if !rest.is_empty() => Command::Run(rest),
        [arg, ..] if !arg.starts_with('-') => Command::Run(args),
        _ => return Err("usage: sudo [-n] [-s | [--] command [args...]]"),
    };
    Ok((noninteractive, command))
}

pub fn run(args: &[&str]) -> Result<usize> {
    let (noninteractive, command) = parse(args)?;
    let caller = sys::uid();
    if caller != 0 {
        let denied = "sudo: not a member of the sudo group";
        let user = accounts::by_uid(caller)?.ok_or(denied)?;
        if !accounts::may_sudo(&user)? {
            return Err(denied);
        }
        if noninteractive {
            return Err("sudo: a password is required");
        }
        if !password::authenticate(Some(&user), "[sudo] Password: ", false)? {
            sys::delay();
            return Err("sudo: authentication failed");
        }
        if !accounts::may_sudo(&user)? {
            return Err("sudo: authorization revoked");
        }
    }
    sys::set_credentials(0, 0, &[]).map_err(|_| "sudo: cannot switch credentials")?;
    // Older disks only include BusyBox. Never use the caller's SHELL.
    let shell = if matches!(sys::lstat(c"/bin/bash"), Err(sys::ENOENT)) {
        "/bin/ash"
    } else {
        BASH
    };
    let env = Environment::sudo(shell);
    match command {
        Command::Shell => exec(shell, &[shell, "-i"], env, false),
        Command::Run(args) => exec(args[0], args, env, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_shell_and_literal_arguments() {
        assert_eq!(parse(&["-s"]), Ok((false, Command::Shell)));
        assert_eq!(parse(&["-n", "-s"]), Ok((true, Command::Shell)));
        assert_eq!(parse(&["--", "-s"]), Ok((false, Command::Run(&["-s"]))));
        assert_eq!(
            parse(&["-n", "echo", "a b"]),
            Ok((true, Command::Run(&["echo", "a b"])))
        );
    }

    #[test]
    fn rejects_invalid_commands() {
        for args in [&[][..], &["-n"], &["--"], &["-s", "id"], &["-x"]] {
            assert!(parse(args).is_err());
        }
    }
}
