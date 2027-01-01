use super::{accounts, exec, password, Environment, Result, BASH};
use neoos_libc as sys;
use sha2::{Digest, Sha256};

const MAX_ATTEMPTS: usize = 3;
const TIMEOUT: usize = 5 * 60;

#[derive(Debug, PartialEq)]
enum Command<'a> {
    Forget,
    Shell,
    Run(&'a [&'a str]),
}

fn parse<'a>(args: &'a [&'a str]) -> Result<(bool, Command<'a>)> {
    let noninteractive = args.first() == Some(&"-n");
    let args = &args[usize::from(noninteractive)..];
    let command = match args {
        ["-k"] => Command::Forget,
        ["-s"] => Command::Shell,
        ["--", rest @ ..] if !rest.is_empty() => Command::Run(rest),
        [arg, ..] if !arg.starts_with('-') => Command::Run(args),
        _ => return Err("usage: sudo [-n] [-k | -s | [--] command [args...]]"),
    };
    Ok((noninteractive, command))
}

// Bind the tty timestamp to the account that authenticated. Replacing the
// shadow entry invalidates it without storing the password or shadow hash.
fn account_tag(name: &str, hash: &str) -> usize {
    let digest = Sha256::new()
        .chain_update(name)
        .chain_update([0])
        .chain_update(hash)
        .finalize();
    usize::from_le_bytes(digest[..size_of::<usize>()].try_into().unwrap())
}

fn needs_password(age: sys::Result<usize>, noninteractive: bool) -> Result<bool> {
    if age.is_ok_and(|seconds| seconds < TIMEOUT) {
        Ok(false)
    } else if noninteractive {
        Err("sudo: a password is required")
    } else {
        Ok(true)
    }
}

fn retry(mut verify: impl FnMut() -> Result<bool>, mut failed: impl FnMut(bool)) -> Result<()> {
    for attempt in 1..=MAX_ATTEMPTS {
        if verify()? {
            return Ok(());
        }
        failed(attempt < MAX_ATTEMPTS);
    }
    Err("sudo: 3 incorrect password attempts")
}

fn authorize(caller: usize, noninteractive: bool) -> Result<()> {
    let denied = "sudo: not a member of the sudo group";
    let user = accounts::by_uid(caller)?.ok_or(denied)?;
    if !accounts::may_sudo(&user)? {
        let _ = sys::tty::forget_sudo();
        return Err(denied);
    }
    let hash = accounts::hash(&user)?.ok_or("sudo: account has no usable password")?;
    let tag = account_tag(&user.name, &hash);
    let prompt = needs_password(sys::tty::sudo_age(tag), noninteractive)?;
    if prompt {
        retry(
            || {
                password::prompt_matches(Some(&hash), "[sudo] Password: ")
                    .map_err(|_| "sudo: password prompt failed or interrupted")
            },
            |retrying| {
                sys::delay();
                if retrying {
                    sys::log("Sorry, try again.\n");
                }
            },
        )?;
    }
    // A password prompt can race a revocation. Check even on cache hits.
    if accounts::by_uid(caller)?.as_ref() != Some(&user)
        || accounts::hash(&user)?.as_ref() != Some(&hash)
        || !accounts::may_sudo(&user)?
    {
        let _ = sys::tty::forget_sudo();
        return Err("sudo: authorization revoked");
    }
    if prompt {
        // A terminal without timestamp support must authenticate next time.
        let _ = sys::tty::remember_sudo(tag);
    }
    Ok(())
}

pub fn run(args: &[&str]) -> Result<usize> {
    let (noninteractive, command) = parse(args)?;
    if command == Command::Forget {
        return sys::tty::forget_sudo()
            .map(|_| 0)
            .map_err(|_| "sudo: no controlling terminal");
    }
    let caller = sys::uid();
    if caller != 0 {
        authorize(caller, noninteractive)?;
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
        Command::Forget => unreachable!(),
        Command::Shell => exec(shell, &[shell, "-i"], env, false),
        Command::Run(args) => exec(args[0], args, env, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_shell_and_literal_arguments() {
        assert_eq!(parse(&["-k"]), Ok((false, Command::Forget)));
        assert_eq!(parse(&["-s"]), Ok((false, Command::Shell)));
        assert_eq!(parse(&["-n", "-s"]), Ok((true, Command::Shell)));
        assert_eq!(parse(&["--", "-s"]), Ok((false, Command::Run(&["-s"]))));
        assert_eq!(
            parse(&["-n", "echo", "a b"]),
            Ok((true, Command::Run(&["echo", "a b"])))
        );
    }

    #[test]
    fn timestamps_expire_and_noninteractive_calls_never_prompt() {
        assert_eq!(needs_password(Ok(299), true), Ok(false));
        assert!(needs_password(Ok(300), true).is_err());
        assert_eq!(needs_password(Ok(300), false), Ok(true));
        assert!(needs_password(Err(sys::ENOENT), true).is_err());
        assert_eq!(needs_password(Err(sys::EACCES), false), Ok(true));
        assert_ne!(account_tag("neo", "old"), account_tag("neo", "new"));
        assert_ne!(account_tag("neo", "old"), account_tag("other", "old"));
    }

    #[test]
    fn at_most_three_attempts_and_interrupt_stops_immediately() {
        let mut failures = alloc::vec![];
        assert!(retry(|| Ok(false), |again| failures.push(again)).is_err());
        assert_eq!(failures, [true, true, false]);
        let mut responses = [false, false, true].into_iter();
        assert!(retry(|| Ok(responses.next().unwrap()), |_| ()).is_ok());
        assert!(retry(|| Err("cancelled"), |_| panic!()).is_err());
    }

    #[test]
    fn rejects_invalid_commands() {
        for args in [&[][..], &["-n"], &["--"], &["-s", "id"], &["-x"]] {
            assert!(parse(args).is_err());
        }
    }
}
