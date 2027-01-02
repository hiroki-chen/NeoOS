use super::{absolute, cargo, setting, FileSystem, Options, Result, MAC};
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

const C_PROGRAMS: &[(&str, &str)] = &[
    ("simple_c/main.c", "sample_c"),
    ("simple_tcp/server.c", "server"),
    ("simple_tcp/client.c", "client"),
    ("tests/fs.c", "fs"),
    ("tests/apfs_rw.c", "apfs_rw"),
    ("tests/tcp.c", "tcp"),
    ("tests/local_net.c", "local_net_test"),
    ("tests/sigint.c", "sigint"),
    ("tests/sysinfo.c", "sysinfo"),
    ("tests/hostname.c", "hostname_test"),
    ("tests/klogctl.c", "klogctl_test"),
    ("tests/write_hint.c", "write_hint_test"),
    ("tests/flock.c", "flock_test"),
    ("tests/statx.c", "statx_test"),
    ("tests/atime.c", "atime_test"),
    ("tests/security.c", "security_test"),
    ("tests/credentials.c", "credentials_test"),
    ("tests/capabilities.c", "capabilities_test"),
    ("tests/namespaces.c", "namespaces_test"),
    ("tests/mounts.c", "mounts_test"),
    ("tests/memfd.c", "memfd_test"),
    ("tests/cgroup.c", "cgroup_test"),
    ("tests/seccomp.c", "seccomp_test"),
    ("tests/events.c", "events_test"),
    ("tests/wakeups.c", "wakeups_test"),
    ("tests/pty.c", "pty_test"),
    ("tests/ipc.c", "ipc_test"),
    ("tests/smp.c", "smp_test"),
    ("tests/direction_flag.c", "direction_flag_test"),
    ("tests/usage.c", "usage_test"),
    ("tests/exec.c", "exec_test"),
    ("tests/exec_threads.c", "exec_threads_test"),
    ("tests/pdeathsig.c", "pdeathsig_test"),
    ("tests/fast_ids.c", "fast_ids_test"),
    ("tests/rlimit.c", "rlimit_test"),
    ("tests/msync.c", "msync_test"),
    ("tests/madvise.c", "madvise_test"),
    ("tests/shared_mmap.c", "shared_mmap_test"),
    ("tests/vma.c", "vma_test"),
    ("tests/alarm.c", "alarm_test"),
    ("tests/pipe.c", "pipe_test"),
    ("tests/init.c", "init_test"),
    ("tests/tty.c", "tty_test"),
    ("tests/malloc.c", "malloc"),
];

pub fn musl_cc() -> String {
    setting(
        "MUSL_CC",
        if MAC {
            "x86_64-linux-musl-gcc"
        } else {
            "musl-gcc"
        },
    )
}

impl Options {
    pub fn boot_dir(&self) -> PathBuf {
        self.work.join("esp/efi/boot")
    }

    pub fn profile(&self) -> &'static str {
        if self.release {
            "release"
        } else {
            "debug"
        }
    }

    // Cargo reads each target's .cargo/config.toml relative to its working
    // directory. --manifest-path alone would use the host configuration.
    fn compile(&self, dir: &str, task: &str, target: &Path) -> Command {
        let mut cmd = cargo();
        cmd.current_dir(dir)
            .arg(task)
            .arg("--target-dir")
            .arg(target);
        if self.release {
            cmd.arg("--release");
        }
        cmd
    }

    pub fn efi(&self, task: &str) -> Result {
        self.run(&mut self.compile("boot", task, &self.target))?;
        if task == "build" {
            let dest = self.boot_dir();
            self.mkdir(&dest)?;
            self.copy(
                self.target
                    .join("x86_64-unknown-uefi")
                    .join(self.profile())
                    .join("boot.efi"),
                dest.join("bootx64.efi"),
            )?;
            self.copy("boot.cfg", dest.join("boot.cfg"))?;
        }
        Ok(())
    }

    pub fn kernel_binary(&self) -> PathBuf {
        self.target
            .join("x86_64-unknown-none")
            .join(self.profile())
            .join("kernel")
    }

    fn kernel_cmd(&self, task: &str) -> Command {
        let mut cmd = self.compile("kernel", task, &self.target);
        cmd.env("NEOOS_DNS", self.resolver().unwrap_or_default())
            .env("RUST_BACKTRACE", setting("BACKTRACE", "5"))
            .env("OS_LOG_LEVEL", &self.log);
        let mut features = Vec::new();
        if self.fs == FileSystem::Sfs {
            cmd.arg("--no-default-features");
            features.extend(["multiprocessor", "sfs", "mount_sfs", "raw_socket"]);
        } else if env::var("NEOOS_APFS_IO_STATS").as_deref() == Ok("1") {
            features.push("apfs_io_stats");
        }
        if env::var("NEOOS_FIFO_SCHEDULER").as_deref() == Ok("1") {
            features.push("fifo_scheduler");
        }
        if env::var("NEOOS_TURN_STATS").as_deref() == Ok("1") {
            features.push("turn_stats");
        }
        if env::var("NEOOS_SERIAL_SYSCALLS").as_deref() == Ok("1") {
            features.push("serial_syscalls");
        }
        if !MAC {
            if !self.tcg {
                features.push("x2apic");
            }
            features.push("linux_gateway");
        }
        if !features.is_empty() {
            cmd.arg("--features").arg(features.join(","));
        }
        cmd
    }

    pub fn kernel(&self, task: &str) -> Result {
        self.efi(task)?;
        self.run(&mut self.kernel_cmd(task))?;
        if task == "build" {
            self.copy(self.kernel_binary(), self.boot_dir().join("kernel.img"))?;
        }
        Ok(())
    }

    fn sample_target(&self) -> PathBuf {
        if env::var_os("CARGO_TARGET_DIR").is_some() {
            self.target.join("neoos-samples")
        } else {
            absolute("sample_programs/rust/target")
        }
    }

    pub fn samples(&self) -> Result {
        let bin = self.work.join("bin");
        let lib = self.work.join("lib");
        self.mkdir(&bin)?;
        self.mkdir(&lib)?;
        for (source, name) in C_PROGRAMS {
            self.run(
                Command::new(musl_cc())
                    .current_dir("sample_programs")
                    .args(["-static", "-m64", source, "-o"])
                    .arg(bin.join(name)),
            )?;
        }
        self.run(
            Command::new(musl_cc())
                .args([
                    "-m64",
                    "-shared",
                    "-fPIC",
                    "-Wl,-soname,libneoos_test.so",
                    "sample_programs/tests/dynamic_lib.c",
                    "-o",
                ])
                .arg(lib.join("libneoos_test.so")),
        )?;
        // Make the fixed-address child's PT_INTERP string cross a page.
        for (name, flags) in [
            ("dynamic_test", ["-fPIE", "-pie"]),
            (
                "dynamic_exec",
                ["-no-pie", "-Wl,--section-start=.interp=0x401ff8"],
            ),
        ] {
            self.run(
                Command::new(musl_cc())
                    .args(flags)
                    .args(["-m64", "sample_programs/tests/dynamic.c", "-L"])
                    .arg(&lib)
                    .args(["-lneoos_test", "-o"])
                    .arg(bin.join(name)),
            )?;
        }
        let target = self.sample_target();
        self.run(
            self.compile("sample_programs/rust", "build", &target)
                .args(["--bin", "hello_rust"]),
        )?;
        self.copy(
            target
                .join("x86_64-unknown-none")
                .join(self.profile())
                .join("hello_rust"),
            bin.join("hello_rust"),
        )?;
        self.copy(
            "sample_programs/nginx/nginx.conf",
            self.work.join("nginx.conf"),
        )?;

        let dest = self.work.join("busybox");
        if let Some(path) = env::var_os("BUSYBOX") {
            self.copy(path, dest)?;
        } else if !dest.is_file() {
            let tmp = self.work.join("busybox.part");
            self.run(
                Command::new("curl")
                    .args(["-fLsS", "--output"])
                    .arg(&tmp)
                    .arg("https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox"),
            )?;
            self.run(Command::new("chmod").arg("755").arg(&tmp))?;
            if !self.dry {
                fs::rename(tmp, dest)?;
            }
        }
        Ok(())
    }

    // Never remove WORK_DIR recursively. It may be an existing directory
    // supplied by a developer or contain a mounted filesystem.
    pub fn clean(&self, all: bool) -> Result {
        self.run(
            cargo()
                .current_dir("sample_programs/rust")
                .arg("clean")
                .arg("--target-dir")
                .arg(self.sample_target()),
        )?;
        let mut outputs: Vec<_> = C_PROGRAMS
            .iter()
            .map(|(_, name)| self.work.join("bin").join(name))
            .collect();
        for name in [
            "bin/hello_rust",
            "bin/dynamic_test",
            "bin/dynamic_exec",
            "lib/libneoos_test.so",
            "lib/ld-musl-x86_64.so.1",
            "busybox",
            "busybox.part",
            "nginx.conf",
        ] {
            outputs.push(self.work.join(name));
        }
        if all {
            self.run(cargo().arg("clean").arg("--target-dir").arg(&self.target))?;
            for name in ["kernel.img", "bootx64.efi", "boot.cfg"] {
                outputs.push(self.boot_dir().join(name));
            }
        }
        for path in outputs {
            if !self.dry {
                match fs::remove_file(path) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sfs_and_tcg_select_compatible_features() {
        let opts = Options::parse(
            "build",
            ["--tcg", "--fs", "sfs"].map(String::from).into_iter(),
        )
        .unwrap();
        let cmd = opts.kernel_cmd("build");
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        assert!(args.contains(&"--no-default-features"));
        assert!(args.last().unwrap().contains("mount_sfs"));
        assert!(!args.last().unwrap().contains("x2apic"));
        assert_eq!(cmd.get_current_dir(), Some(Path::new("kernel")));
    }
}
