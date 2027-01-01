//! Direct arm64 Image boot. No x86 firmware, host mount or cross C compiler.
use super::{cargo, dtb, setup::installed, Options, Platform, Result, MAC};
use std::{
    fs,
    io::{IsTerminal, Write},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const TARGET: &str = "aarch64-unknown-none-softfloat";

fn objcopy() -> Result<PathBuf> {
    let rustc = |args: &[&str]| -> Result<String> {
        let output = Command::new("rustc").args(args).output()?;
        if !output.status.success() {
            return Err("cannot query rustc".into());
        }
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    };
    let info = rustc(&["-vV"])?;
    let host = info
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .ok_or("missing rustc host")?;
    let path = PathBuf::from(rustc(&["--print", "sysroot"])?)
        .join("lib/rustlib")
        .join(host)
        .join("bin/llvm-objcopy");
    if !path.is_file() {
        return Err("install rustup component llvm-tools-preview".into());
    }
    Ok(path)
}

impl Options {
    pub fn arm(&self, task: &str) -> Result {
        let apple = self.platform == Platform::Apple;
        match task {
            "setup" => {
                if !self.dry {
                    objcopy()?;
                }
                if !apple && !installed("qemu-system-aarch64") {
                    let package = if MAC { "qemu" } else { "qemu-system-arm" };
                    if self.check_setup {
                        return Err(format!("missing {package}").into());
                    }
                    let mut cmd = if MAC {
                        Command::new("brew")
                    } else {
                        let mut cmd = Command::new("sudo");
                        cmd.arg("apt-get");
                        cmd
                    };
                    self.run(cmd.args(["install", package]))?;
                }
                Ok(())
            }
            "build" | "check" | "clippy" => self.arm_build(task),
            _ if apple => Err("Apple is build-only. See doc/apple.md for booting it.".into()),
            "image" => {
                self.arm_init("build")?;
                self.arm_image()
            }
            "boot" => self.arm_boot(false),
            "run" | "debug" | "test-run" => {
                self.arm_build("build")?;
                if self.needs_image()? {
                    self.arm_image()?;
                }
                self.arm_boot(task == "test-run")
            }
            _ => Err(format!("unsupported ARM task {task}").into()),
        }
    }

    fn arm_cargo(&self, task: &str) -> Command {
        let mut cmd = cargo();
        cmd.arg(task)
            .args(["--target", TARGET, "-Zbuild-std=core,alloc", "--target-dir"])
            .arg(&self.target);
        if self.release {
            cmd.arg("--release");
        }
        cmd
    }

    fn arm_init(&self, task: &str) -> Result {
        self.run(self.arm_cargo(task).args(["-p", "neoos-arm-init"]))?;
        if task == "build" {
            self.mkdir(&self.work)?;
            self.copy(
                self.target
                    .join(TARGET)
                    .join(self.profile())
                    .join("arm-init"),
                self.work.join("init"),
            )?;
        }
        Ok(())
    }

    fn arm_build(&self, task: &str) -> Result {
        let mut cmd = self.arm_cargo(task);
        cmd.current_dir("kernel").arg("--no-default-features");
        let board = if self.platform == Platform::Apple {
            "apple"
        } else {
            "qemu-virt"
        };
        cmd.args(["--features", board]);
        self.run(&mut cmd)?;
        if task == "build" {
            self.mkdir(&self.work)?;
            let tool = if self.dry {
                "llvm-objcopy".into()
            } else {
                objcopy()?
            };
            self.run(
                Command::new(tool)
                    .args(["-O", "binary"])
                    .arg(self.target.join(TARGET).join(self.profile()).join("kernel"))
                    .arg(self.work.join("Image")),
            )?;
        }
        self.arm_init(task)?;
        if task == "build" && self.platform == Platform::Apple {
            self.apple_payload()?;
        }
        Ok(())
    }

    /// Everything m1n1 loads next to the kernel. These are build products,
    /// so unlike a disk they are replaced each time.
    fn apple_payload(&self) -> Result {
        let (tree, disk) = (self.work.join("neoos.dtb"), self.work.join("initrd"));
        eprintln!("+ write {}", tree.display());
        if !self.dry {
            fs::write(tree, dtb::j716s())?;
            if disk.symlink_metadata().is_ok() {
                fs::remove_file(&disk)?;
            }
        }
        // Small enough for a quick USB transfer.
        self.run(self.mksfs(disk).arg("4"))
    }

    fn mksfs(&self, disk: PathBuf) -> Command {
        let mut cmd = cargo();
        cmd.args(["run", "--release", "--manifest-path", "tools/Cargo.toml"])
            .args(["-p", "mksfs", "--"])
            .arg(disk)
            .arg(self.work.join("init"));
        cmd
    }

    fn arm_image(&self) -> Result {
        let disk = self.work.join(&self.disk);
        if !self.dry && disk.symlink_metadata().is_ok() {
            return Err(format!(
                "{} already exists. Choose a new --disk name.",
                disk.display()
            )
            .into());
        }
        self.run(&mut self.mksfs(disk))
    }

    fn arm_qemu(&self, test: bool) -> Command {
        let mut cmd = Command::new("qemu-system-aarch64");
        let (accel, cpu) = if self.hvf {
            ("hvf", "host")
        } else {
            ("tcg,thread=single", "neoverse-n1")
        };
        cmd.current_dir(&self.work).args([
            "-machine",
            // HVF has no GICv2 emulation.
            "virt,gic-version=3",
            "-accel",
            accel,
            "-cpu",
            cpu,
            "-smp",
            "1",
            "-m",
            &self
                .memory_gib
                .map_or_else(|| "512M".into(), |n| format!("{n}G")),
            "-display",
            "none",
            "-nic",
            "none",
            "-kernel",
            "Image",
            "-global",
            "virtio-mmio.force-legacy=false",
            // The disk is immutable. Some hosts lack QEMU's file locking API.
            "-drive",
            &format!(
                "file={},format=raw,readonly=on,file.locking=off,if=none,id=fs",
                self.disk
            ),
            "-device",
            "virtio-blk-device,drive=fs",
        ]);
        if test || !std::io::stdin().is_terminal() {
            // The QEMU monitor multiplexor can consume piped guest input.
            cmd.args(["-serial", "stdio"]);
            if !self.monitor {
                cmd.args(["-monitor", "none"]);
            }
        } else {
            cmd.args(["-serial", "mon:stdio", "-echr", "29"]);
        }
        if self.monitor {
            cmd.args(["-monitor", "telnet:127.0.0.1:23333,server=on,wait=off"]);
        }
        if self.debug {
            cmd.args(["-gdb", "tcp:127.0.0.1:1234", "-S"]);
        }
        cmd
    }

    fn arm_boot(&self, test: bool) -> Result {
        if self.hvf && !self.dry && !(MAC && cfg!(target_arch = "aarch64")) {
            return Err("--hvf needs an Apple Silicon Mac".into());
        }
        if !self.dry {
            for name in ["Image", &self.disk] {
                let file = self.work.join(name);
                if !file.symlink_metadata().is_ok_and(|m| m.is_file()) {
                    return Err(format!("expected a regular file at {}", file.display()).into());
                }
            }
        }
        let mut cmd = self.arm_qemu(test);
        if !test || self.dry {
            return self.run(&mut cmd);
        }
        eprintln!("+ {cmd:?}");
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let input = child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"help\ncat /motd\nuptime\nselftest\npoweroff\n");
        let start = Instant::now();
        while child.try_wait()?.is_none() {
            if input.is_err() || start.elapsed() > Duration::from_secs(90) {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let output = child.wait_with_output()?;
        let text = String::from_utf8_lossy(&output.stdout);
        print!("{text}");
        input?;
        if !output.status.success()
            || !text.contains("arm-init (PID 1)")
            || !text.contains("cat FILE")
            || text.matches("Welcome to NeoOS on AArch64!").count() != 2
            || !text.contains("EL0 syscall checks passed")
            || !text.contains("EL0 timer checks passed")
            || !text.contains(" timer ticks, ")
            || text.contains(", 0 from EL0")
            || !text.lines().any(|line| {
                line.strip_suffix(" s")
                    .is_some_and(|s| s.parse::<f64>().is_ok())
            })
            || !text.contains("init exited with status 0")
            || !text.contains("NeoOS: poweroff")
        {
            return Err("AArch64 boot test failed or timed out".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(task: &str, args: &[&str]) -> Result<Options> {
        Options::parse(task, args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn platform_defaults_are_isolated() {
        let opts = options("run", &["--platform", "aarch64", "--work-dir", "test"]).unwrap();
        assert!(opts.work.ends_with("test/aarch64"));
        assert_eq!(opts.disk, "disk.raw");
        let cmd = opts.arm_qemu(false);
        assert_eq!(cmd.get_program(), "qemu-system-aarch64");
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(args.windows(2).any(|a| a == ["-kernel", "Image"]));
        assert!(args
            .iter()
            .any(|a| a.starts_with("file=disk.raw,format=raw,readonly=on")));
        assert!(args.contains(&"virtio-blk-device,drive=fs"));
        assert!(args.windows(2).any(|a| a == ["-cpu", "neoverse-n1"]));
        let opts = options("run", &["--platform", "aarch64", "--hvf"]).unwrap();
        let cmd = opts.arm_qemu(false);
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(args.windows(2).any(|a| a == ["-accel", "hvf"]));
        assert!(args.windows(2).any(|a| a == ["-cpu", "host"]));
        assert!(options("run", &["--hvf"]).is_err());
        assert!(options("run", &["--platform", "aarch64", "--hvf", "--tcg"]).is_err());
        let opts = options("run", &["--platform", "apple", "--dry-run"]).unwrap();
        assert!(opts.work.ends_with("apple"));
        assert!(opts.execute("run").is_err());
        opts.execute("build").unwrap();
    }

    #[test]
    fn reject_unsupported_options_and_image_collisions() {
        for args in [
            ["--platform", "arm32"],
            ["--cpus", "2"],
            ["--disk", "Image"],
            ["--disk", "init"],
            ["--disk", "../disk.img"],
            ["--fs", "apfs"],
            ["--forward", "2222:22"],
        ] {
            assert!(options("run", &["--platform", "aarch64", args[0], args[1]]).is_err());
        }
    }

    #[test]
    fn image_refuses_to_replace_an_existing_file() {
        let mut opts =
            options("image", &["--platform", "aarch64", "--disk", "Cargo.toml"]).unwrap();
        opts.work = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(!opts.needs_image().unwrap());
        assert!(opts
            .arm_image()
            .unwrap_err()
            .to_string()
            .contains("already exists"));
    }

    #[test]
    fn dry_run_never_creates_an_arm_image() {
        let opts = options(
            "run",
            &[
                "--platform",
                "aarch64",
                "--dry-run",
                "--work-dir",
                &format!("/tmp/neoos-arm-dry-{}", std::process::id()),
            ],
        )
        .unwrap();
        opts.execute("run").unwrap();
        assert!(!opts.work.exists());
    }
}
