//! Host-side build and development commands. Keep this crate dependency-free so
//! setup and help also work before Cargo has fetched the kernel dependencies.
mod alpine;
mod arm;
mod build;
mod dtb;
mod firmware;
mod image;
mod m1n1;
mod qemu;
mod setup;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAC: bool = cfg!(target_os = "macos");
const HELP: &str = "\
Usage: cargo xtask <task> [options]  (from the repository root)
  setup [--check]   Install host dependencies, or only check for missing tools
  efi               Build and stage the UEFI loader and boot.cfg
  build             Stage the loader and kernel in WORK_DIR/esp/efi/boot
  check | clippy    Check the loader and kernel with their respective targets
  samples           Compile the Rust and C samples and stage BusyBox
  npkg              Build a portable npkg.tar.gz for an existing Alpine-enabled disk
  image             Build samples, install Alpine tools and replace the selected disk
  boot              Boot the staged loader and kernel with an existing disk
  run               Build and boot, creating the disk only if missing
  debug             As run, pausing at startup for GDB on localhost:1234
  test-run          As run with tools/test_jump.S in place of the Rust kernel
  clean-app         Clean the sample binaries and their Cargo artifacts
  clean             Clean Cargo and generated files, retaining disk images

ARM platforms:
  --platform aarch64   QEMU virt, one core, read-only SFS in WORK_DIR/aarch64
  --platform apple     Build the files that m1n1 boots in WORK_DIR/apple
  firmware             Fetch the N1's wireless firmware from Apple for later builds
  m1n1                 Also build our m1n1 fork and attach NeoOS, always optimized
  test-run --platform aarch64   Boot /init, test the console and power off
  image --platform aarch64      Create a new disk without replacing existing files

Options:
  --platform NAME   x86_64 (default), aarch64 or apple
  --work-dir PATH   Output directory (WORK_DIR, default ./test)
  --fs apfs|sfs     Kernel root filesystem and image format (FILE_SYSTEM)
  --disk NAME       Disk name (x86 QCOW2 disk.img, AArch64 SFS disk.raw)
  --m1n1 PATH       Use this m1n1 source tree instead of our fork (M1N1_DIR)
  --release         Build optimized binaries
  --log-level LVL   Kernel log level (OS_LOG_LEVEL, default info)
  --reuse-disk      Require an existing disk, fail if missing
  --tcg             Use software emulation and the legacy APIC
  --hvf             Run --platform aarch64 on the host CPU of an Apple Silicon Mac
  --cpus N          Virtual CPUs (default 32, TCG requires 1)
  --memory-gib N    Guest RAM in GiB (default 8, or 1 with TCG)
  --no-net          Disable QEMU networking
  --tap             Use a preconfigured tap0 instead of Linux user networking
  --forward H:G     Forward TCP from 127.0.0.1:H to guest port G on Linux
  --monitor         Bind the QEMU monitor to localhost:23333 (MONITOR=1)
  --debug           Pause for GDB (DEBUG=1)
  --dry-run         Show commands without executing them or writing output

Aliases: cargo x, cargo kbuild, cargo kcheck, cargo krun, cargo kdebug,
  cargo m1n1";

#[derive(Clone, Copy, PartialEq)]
enum FileSystem {
    Apfs,
    Sfs,
}

#[derive(Clone, Copy, PartialEq)]
enum Platform {
    X86,
    Aarch64,
    Apple,
}

struct Options {
    platform: Platform,
    work: PathBuf,
    target: PathBuf,
    m1n1: Option<PathBuf>,
    disk: String,
    fs: FileSystem,
    log: String,
    release: bool,
    reuse: bool,
    tcg: bool,
    hvf: bool,
    cpus: Option<std::num::NonZeroU8>,
    memory_gib: Option<std::num::NonZeroU16>,
    no_net: bool,
    tap: bool,
    forward: Option<(u16, u16)>,
    monitor: bool,
    debug: bool,
    dry: bool,
    check_setup: bool,
}

fn setting(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn absolute(path: impl AsRef<Path>) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join(path)
}

fn cargo() -> Command {
    Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

impl Options {
    fn parse(task: &str, mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut filesystem = None;
        let mut disk = None;
        let mut opts = Self {
            platform: if matches!(task, "m1n1" | "firmware") {
                Platform::Apple
            } else {
                Platform::X86
            },
            work: absolute(setting("WORK_DIR", "test")),
            target: absolute(setting("CARGO_TARGET_DIR", "target")),
            m1n1: env::var_os("M1N1_DIR").map(absolute),
            disk: String::new(),
            fs: FileSystem::Apfs,
            log: setting("OS_LOG_LEVEL", "info"),
            release: task == "m1n1",
            reuse: false,
            tcg: false,
            hvf: false,
            cpus: None,
            memory_gib: None,
            no_net: false,
            tap: false,
            forward: None,
            monitor: setting("MONITOR", "0") == "1",
            debug: task == "debug" || setting("DEBUG", "0") == "1",
            dry: false,
            check_setup: false,
        };

        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
            match arg.as_str() {
                "--work-dir" => opts.work = absolute(value()?),
                "--platform" => {
                    opts.platform = match value()?.as_str() {
                        "x86_64" => Platform::X86,
                        "aarch64" => Platform::Aarch64,
                        "apple" => Platform::Apple,
                        name => return Err(format!("unknown platform {name}").into()),
                    }
                }
                "--m1n1" if task == "m1n1" => opts.m1n1 = Some(absolute(value()?)),
                "--fs" => filesystem = Some(value()?),
                "--disk" => disk = Some(value()?),
                "--log-level" => opts.log = value()?,
                "--release" => opts.release = true,
                "--reuse-disk" => opts.reuse = true,
                "--tcg" => opts.tcg = true,
                "--hvf" => opts.hvf = true,
                "--cpus" => opts.cpus = Some(value()?.parse()?),
                "--memory-gib" => opts.memory_gib = Some(value()?.parse()?),
                "--no-net" => opts.no_net = true,
                "--tap" => opts.tap = true,
                "--forward" => {
                    let ports = value()?;
                    let (host, guest) = ports
                        .split_once(':')
                        .ok_or("expected --forward HOST_PORT:GUEST_PORT")?;
                    let (host, guest) = (host.parse()?, guest.parse()?);
                    if host == 0 || guest == 0 {
                        return Err("port numbers must be positive".into());
                    }
                    opts.forward = Some((host, guest));
                }
                "--monitor" => opts.monitor = true,
                "--debug" => opts.debug = true,
                "--dry-run" => opts.dry = true,
                "--check" if task == "setup" => opts.check_setup = true,
                _ => return Err(format!("unknown option {arg}\n{HELP}").into()),
            }
        }
        let filesystem = if opts.platform == Platform::X86 {
            opts.disk = disk.unwrap_or_else(|| setting("DISK", "disk.img"));
            filesystem.unwrap_or_else(|| setting("FILE_SYSTEM", "apfs"))
        } else {
            opts.work.push(if opts.platform == Platform::Apple {
                "apple"
            } else {
                "aarch64"
            });
            opts.disk = disk.unwrap_or_else(|| "disk.raw".into());
            if opts.cpus.is_some_and(|n| n.get() != 1) || opts.tap || opts.forward.is_some() {
                return Err("ARM currently supports one CPU and no network".into());
            }
            if opts.disk.eq_ignore_ascii_case("Image") || opts.disk.eq_ignore_ascii_case("init") {
                return Err("disk name conflicts with ARM boot files".into());
            }
            if task == "test-run" && opts.debug {
                return Err("test-run cannot pause for GDB".into());
            }
            if filesystem.as_deref().is_some_and(|s| s != "sfs") {
                return Err("the ARM boot disk requires SFS".into());
            }
            "sfs".to_string()
        };
        if opts.hvf && (opts.platform != Platform::Aarch64 || opts.tcg) {
            return Err("--hvf requires --platform aarch64 and excludes --tcg".into());
        }
        if opts.tcg && opts.cpus.is_some_and(|n| n.get() != 1) {
            return Err("--tcg requires --cpus 1".into());
        }
        if (opts.tap || opts.forward.is_some())
            && (opts.no_net || MAC || (opts.tap && opts.forward.is_some()))
        {
            return Err(
                "use --tap or --forward only with networking enabled on Linux, one at a time"
                    .into(),
            );
        }
        opts.fs = match filesystem.as_str() {
            "apfs" => FileSystem::Apfs,
            "sfs" => FileSystem::Sfs,
            _ => return Err(format!("unsupported filesystem {filesystem}").into()),
        };
        if Path::new(&opts.disk).file_name() != Some(opts.disk.as_ref()) || opts.disk.contains(',')
        {
            return Err("DISK must be a file name without commas or directories".into());
        }
        if ["kernel.log", "qemu.log"]
            .iter()
            .any(|name| opts.disk.eq_ignore_ascii_case(name))
        {
            return Err("DISK conflicts with a QEMU log file in the work directory".into());
        }
        if opts.reuse && !matches!(task, "boot" | "run" | "debug" | "test-run") {
            return Err("--reuse-disk is only available with boot, run, debug and test-run".into());
        }
        Ok(opts)
    }

    fn run(&self, cmd: &mut Command) -> Result {
        eprintln!("+ {cmd:?}");
        if !self.dry {
            let status = cmd
                .status()
                .map_err(|e| format!("cannot run {cmd:?}: {e}"))?;
            if !status.success() {
                return Err(format!("{cmd:?} failed ({status})").into());
            }
        }
        Ok(())
    }

    fn mkdir(&self, path: impl AsRef<Path>) -> Result {
        if !self.dry {
            fs::create_dir_all(path)?;
        }
        Ok(())
    }

    fn copy(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> Result {
        let (from, to) = (from.as_ref(), to.as_ref());
        eprintln!("+ copy {} -> {}", from.display(), to.display());
        if !self.dry {
            if to.exists() && from.canonicalize()? == to.canonicalize()? {
                // BUSYBOX may point to the copy already in WORK_DIR.
                return Ok(());
            }
            fs::copy(from, to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
        Ok(())
    }

    fn needs_image(&self) -> std::io::Result<bool> {
        if self.reuse {
            return Ok(false);
        }
        // A dangling symlink still names a user-owned directory entry.
        // Let qemu() reject it instead of replacing it during an ordinary run.
        match self.work.join(&self.disk).symlink_metadata() {
            Ok(_) => Ok(false),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(err) => Err(err),
        }
    }

    fn execute(&self, task: &str) -> Result {
        if self.platform != Platform::X86 {
            return self.arm(task);
        }
        match task {
            "setup" => self.setup(),
            "efi" => self.efi("build"),
            "build" | "check" | "clippy" => self.kernel(task),
            "samples" => self.samples(),
            "image" => self.image(),
            "npkg" => self.npkg(),
            "boot" => {
                if !self.dry {
                    for name in ["bootx64.efi", "boot.cfg", "kernel.img"] {
                        let file = self.boot_dir().join(name);
                        if !file.is_file() {
                            return Err(format!("missing boot file {}", file.display()).into());
                        }
                    }
                }
                self.qemu()
            }
            "run" | "debug" | "test-run" => {
                if task == "test-run" {
                    self.efi("build")?;
                    self.run(
                        Command::new("gcc")
                            .arg(setting("TEST_KERNEL", "tools/test_jump.S"))
                            .args(["-no-pie", "-nostartfiles", "-o"])
                            .arg(self.boot_dir().join("kernel.img")),
                    )?;
                } else {
                    self.kernel("build")?;
                }
                if self.needs_image()? {
                    self.image()?;
                }
                self.qemu()
            }
            "clean" | "clean-app" => self.clean(task == "clean"),
            _ => Err(format!("unknown task {task}\n{HELP}").into()),
        }
    }
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let task = args.next().unwrap_or_default();
    if matches!(task.as_str(), "" | "help" | "-h" | "--help")
        || env::args().skip(2).any(|a| a == "--help" || a == "-h")
    {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    match Options::parse(&task, args).and_then(|opts| opts.execute(&task)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_options_and_incomplete_values_fail_before_building() {
        for args in [
            vec!["--fs", "unknown"],
            vec!["--disk", "qemu.log"],
            vec!["--disk", "kernel.log"],
            vec!["--disk", "QEMU.LOG"],
            vec!["--work-dir"],
            vec!["--reuse-disk"],
            vec!["--bad-flag"],
        ] {
            assert!(Options::parse("image", args.into_iter().map(String::from)).is_err());
        }
    }

    #[test]
    fn boot_reuses_existing_disk_and_only_creates_missing_images() {
        let mut opts =
            Options::parse("run", ["--disk".into(), "Cargo.toml".into()].into_iter()).unwrap();
        opts.work = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(!opts.needs_image().unwrap());
        opts.work = env::temp_dir().join(format!("xtask missing disk {}", std::process::id()));
        assert!(opts.needs_image().unwrap());
        opts.reuse = true;
        assert!(!opts.needs_image().unwrap());
    }

    #[test]
    fn boot_requires_staged_files_without_creating_them() {
        let mut opts = Options::parse("boot", ["--reuse-disk".into()].into_iter()).unwrap();
        opts.work = env::temp_dir().join(format!("xtask boot {}", std::process::id()));
        assert!(!opts.work.exists());
        let err = opts.execute("boot").unwrap_err();
        assert!(err.to_string().contains("bootx64.efi"));
        assert!(!opts.work.exists());
        opts.dry = true;
        opts.execute("boot").unwrap();
        assert!(!opts.work.exists());
    }

    #[test]
    fn dry_run_never_stages_or_launches_anything() {
        let dir = env::temp_dir().join(format!("xtask dry run {}", std::process::id()));
        let mut opts = Options::parse("run", ["--dry-run".into()].into_iter()).unwrap();
        opts.work = dir.clone();
        assert!(!dir.exists());
        opts.execute("run").unwrap();
        assert!(!dir.exists());
    }
}
