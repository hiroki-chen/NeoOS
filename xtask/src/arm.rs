//! Direct arm64 Image boot. No x86 firmware, host mount or cross C compiler.
use super::{cargo, dtb, firmware, setup::installed, Options, Platform, Result, MAC};
use std::{
    fs,
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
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
            "m1n1" if apple => self.m1n1_image(),
            "firmware" if apple => self.fetch_firmware(),
            _ if apple => Err("Apple is build-only. See doc/apple.md for booting it.".into()),
            "image" => {
                self.arm_init("build")?;
                self.arm_root()?;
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
        if task == "build" {
            self.arm_root()?;
            if self.platform == Platform::Apple {
                self.apple_payload()?;
            }
        }
        Ok(())
    }

    /// Collect the files of the root filesystem in WORK_DIR/root.
    fn arm_root(&self) -> Result {
        let root = self.work.join("root");
        if !self.dry && root.symlink_metadata().is_ok() {
            fs::remove_dir_all(&root)?;
        }
        // Mount points for the kernel, and our own configuration.
        for name in ["dev", "etc", "proc", "sys", "tmp"] {
            self.mkdir(root.join(name))?;
        }
        let files = Path::new("userspace/arm-init/root/etc");
        for name in ["group", "motd", "passwd", "profile", "selftest.sh"] {
            self.copy(files.join(name), root.join("etc").join(name))?;
        }
        self.copy(self.work.join("init"), root.join("init"))?;
        self.arm_busybox(&root)
    }

    /// Everything m1n1 loads next to the kernel. These are build products,
    /// so unlike a disk they are replaced each time.
    fn apple_payload(&self) -> Result {
        let tree = self.work.join("neoos.dtb");
        let disks = ["initrd", "initrd-min"].map(|name| self.work.join(name));
        eprintln!("+ write {}", tree.display());
        if !self.dry {
            fs::write(tree, dtb::j716s())?;
            for disk in &disks {
                if disk.symlink_metadata().is_ok() {
                    fs::remove_file(disk)?;
                }
            }
        }
        // The small one has no BusyBox. It fits into a boot object together
        // with the kernel and m1n1.
        let root = self.work.join("root-min");
        for name in ["dev", "proc", "sys", "tmp"] {
            self.mkdir(root.join(name))?;
        }
        self.copy(self.work.join("init"), root.join("init"))?;
        let root_full = self.work.join("root");
        let firmware = self.work.join("firmware").join(firmware::NAME);
        let with_firmware = firmware.is_file();
        if with_firmware {
            // The kernel looks for it there, like the driver for Linux.
            let dir = root_full.join("lib/firmware/apple/centauri");
            self.mkdir(&dir)?;
            self.copy(&firmware, dir.join(firmware::NAME))?;
        } else {
            println!("No Wi-Fi firmware. To add it, run: cargo xtask firmware");
        }
        // Mostly empty blocks, which compress well.
        let [full, min] = disks;
        let size = if with_firmware { "40" } else { "6" };
        self.run(self.mksfs(full, &root_full).arg(size))?;
        self.run(self.mksfs(min, &root).arg("2"))
    }

    fn mksfs(&self, disk: PathBuf, root: &Path) -> Command {
        let mut cmd = cargo();
        cmd.args(["run", "--release", "--manifest-path", "tools/Cargo.toml"])
            .args(["-p", "mksfs", "--"])
            .arg(disk)
            .arg(root);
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
        // The guest cannot write to it, and not every host has sparse files.
        self.run(self.mksfs(disk, &self.work.join("root")).arg("64"))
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
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        // Show the progress and keep what the checks below need.
        let (sender, output) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(count @ 1..) = stdout.read(&mut buf) {
                let _ = std::io::stdout().write_all(&buf[..count]);
                let _ = std::io::stdout().flush();
                let _ = sender.send(buf[..count].to_vec());
            }
        });
        let deadline = Instant::now() + Duration::from_secs(300);
        let mut text = Vec::new();
        // Type like a person would: wait for what each line leads to.
        let result = SESSION.iter().try_for_each(|(expected, input)| -> Result {
            while !String::from_utf8_lossy(&text).contains(expected) {
                let left = deadline.saturating_duration_since(Instant::now());
                let Ok(bytes) = output.recv_timeout(left) else {
                    return Err(format!("no {expected:?} from the guest").into());
                };
                text.extend(bytes);
            }
            text.clear();
            Ok(stdin.write_all(input.as_bytes())?)
        });
        // The last input turns the machine off.
        while result.is_ok() && child.try_wait()?.is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let stopped = child.try_wait()?;
        if stopped.is_none() {
            child.kill()?;
            child.wait()?;
        }
        reader.join().map_err(|_| "cannot read the console")?;
        result?;
        if !stopped.is_some_and(|status| status.success()) {
            return Err("the guest did not power off".into());
        }
        println!("AArch64 boot test passed");
        Ok(())
    }
}

/// What the boot test waits for, and what it types then. The expected text
/// must not appear in the echo of an earlier line.
const SESSION: &[(&str, &str)] = &[
    ("neoos:~# ", "echo $((6 * 7)) $HOME $0\n"),
    ("42 /tmp -ash", "sh -c 'echo up$((1 + 1)); sleep 300'\n"),
    // Keyboard signals and job control. The output shows that the command is
    // in the foreground.
    ("up2", "\x03"),
    ("neoos:~# ", "sh -c 'echo up$((1 + 2)); sleep 300'\n"),
    ("up3", "\x1a"),
    ("Stopped", "kill %1; fg; echo gone=$?\n"),
    (
        "gone=143",
        "sh -c 'echo up$((2 + 2)); cat > note'; echo saved=$?\n",
    ),
    ("up4", "typed text\n\x04"),
    ("saved=0", "rev note\n"),
    ("txet depyt", "exit\n"),
    // A new session starts and sees the files of the old one.
    ("Welcome to NeoOS on AArch64!", "ls /tmp\n"),
    ("note", "sh /etc/selftest.sh\n"),
    ("All self-tests passed", "poweroff\n"),
];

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
