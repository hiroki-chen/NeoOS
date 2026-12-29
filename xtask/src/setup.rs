use super::{build::musl_cc, cargo, FileSystem, Options, Result, MAC};
use std::env;
use std::path::Path;
use std::process::Command;

pub fn installed(name: &str) -> bool {
    env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|p| p.join(name).is_file())
}

pub fn formatter() -> Option<std::path::PathBuf> {
    for name in ["mkapfs", "mkfs.apfs"] {
        if installed(name) {
            return Some(name.into());
        }
        let path = Path::new("/usr/sbin").join(name);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

impl Options {
    pub fn setup(&self) -> Result {
        self.run(Command::new("rustup").args(["show", "active-toolchain"]))?;
        self.run(Command::new("rustc").arg("--version"))?;
        let mut packages = Vec::new();
        let cc = musl_cc();
        for (tool, package) in [
            ("nasm", "nasm"),
            (
                "qemu-system-x86_64",
                if MAC { "qemu" } else { "qemu-system-x86" },
            ),
            ("qemu-img", if MAC { "qemu" } else { "qemu-utils" }),
            (
                &cc,
                if MAC {
                    "filosottile/musl-cross/musl-cross"
                } else {
                    "musl-tools"
                },
            ),
            ("curl", "curl"),
        ] {
            if !installed(tool) && !packages.contains(&package) {
                packages.push(package);
            }
        }
        if !MAC {
            if !self.firmware().is_file() {
                packages.push("ovmf");
            }
            if self.fs == FileSystem::Apfs {
                if formatter().is_none() {
                    packages.push("apfsprogs");
                }
                if env::var("NEOOS_APFS_MOUNT").as_deref() != Ok("1") && !installed("tar") {
                    packages.push("tar");
                }
            }
        }
        let sfs = self.fs == FileSystem::Sfs && !installed("rcore-fs-fuse");
        if self.check_setup {
            if sfs {
                packages.push("rcore-fs-fuse");
            }
            if !packages.is_empty() {
                return Err(format!("missing packages: {}", packages.join(", ")).into());
            }
        } else {
            if !packages.is_empty() {
                let mut cmd = if MAC {
                    Command::new("brew")
                } else {
                    Command::new("sudo")
                };
                if !MAC {
                    cmd.arg("apt-get");
                }
                self.run(cmd.arg("install").args(packages))?;
            }
            if sfs {
                self.run(cargo().args([
                    "install",
                    "--git",
                    "https://github.com/rcore-os/rcore-fs.git",
                    "--rev",
                    "7f5eeac",
                    "rcore-fs-fuse",
                ]))?;
            }
        }
        if !MAC && !Path::new("/dev/kvm").exists() {
            eprintln!("No /dev/kvm found. Pass --tcg to use software emulation.");
        }
        if !MAC && self.fs == FileSystem::Apfs {
            eprintln!("Linux APFS images use a boot archive by default. Set NEOOS_APFS_MOUNT=1 to populate the volume with a writable host driver.");
        }
        Ok(())
    }
}
