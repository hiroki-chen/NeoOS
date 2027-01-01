use std::{env, fs, io, os::fd::AsRawFd, process::ExitCode};

#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
compile_error!("build nextctl for x86_64-unknown-linux-musl");

unsafe extern "C" {
    fn syscall(nr: std::ffi::c_long, ...) -> std::ffi::c_long;
}

fn run() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "list" => print!("{}", fs::read_to_string("/proc/next")?),
        [cmd, path] if cmd == "load" => {
            // Only the NeXT-enabled NeoOS kernel provides this interface.
            fs::metadata("/proc/next")
                .map_err(|_| io::Error::other("NeXT is unavailable on this kernel"))?;
            let file = fs::File::open(path)?;
            const SYS_FINIT_MODULE: std::ffi::c_long = 313;
            // SAFETY: the descriptor and empty parameter string stay alive through the call.
            if unsafe { syscall(SYS_FINIT_MODULE, file.as_raw_fd(), c"".as_ptr(), 0_u64) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        _ => {
            return Err(io::Error::other(
                "usage: nextctl list | nextctl load DRIVER.next",
            ))
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nextctl: {e}");
            ExitCode::FAILURE
        }
    }
}
