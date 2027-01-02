use super::{setup::formatter, FileSystem, Options, Result, MAC};
use std::fs;
use std::path::Path;
use std::process::{self, Command};

impl Options {
    fn rootfs(&self, root: &Path) -> Result {
        for dir in [
            "dev",
            "proc",
            "sys",
            "etc/init.d",
            "usr/share/git-core/templates",
            "usr/local/nginx/conf",
            "usr/local/nginx/logs",
        ] {
            self.mkdir(root.join(dir))?;
        }
        for name in ["bin", "lib", "busybox"] {
            self.run(
                Command::new("cp")
                    .arg("-R")
                    .arg(self.work.join(name))
                    .arg(root),
            )?;
        }
        self.alpine(root)?;
        self.dropbear(root)?;
        self.tcc(root)?;
        self.copy(
            self.work.join("nginx.conf"),
            root.join("usr/local/nginx/conf/nginx.conf"),
        )?;
        if !self.dry {
            fs::write(root.join("usr/local/nginx/logs/error.log"), "")?;
            // Dropbear supplies a minimal PATH. Login shells should see the
            // same tools over SSH and on the local console.
            fs::write(
                root.join("etc/profile"),
                "export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin\n",
            )?;
            if let Some(dns) = self.resolver() {
                fs::write(root.join("etc/resolv.conf"), format!("nameserver {dns}\n"))?;
            }
            fs::write(
                root.join("etc/passwd"),
                include_str!("../../userspace/init/passwd"),
            )?;
            fs::write(
                root.join("etc/group"),
                include_str!("../../userspace/init/group"),
            )?;
        }
        Ok(())
    }

    // tools/build-tcc.sh publishes this tree only after the static link test.
    fn tcc(&self, root: &Path) -> Result {
        let stage = match std::env::var_os("NEOOS_TCC_DIR") {
            Some(dir) => std::path::PathBuf::from(dir),
            None if Path::new("build/tcc/root").is_dir() => "build/tcc/root".into(),
            None => return Ok(()),
        };
        for name in [
            "usr/bin/tcc",
            "usr/src/tcc/tcc.c",
            "usr/include/stdio.h",
            "usr/lib/crt1.o",
            "usr/lib/libc.a",
            "usr/lib/tcc/libtcc1.a",
        ] {
            if !self.dry && !stage.join(name).is_file() {
                return Err(format!(
                    "incomplete TinyCC installation, missing {}",
                    stage.join(name).display()
                )
                .into());
            }
        }
        // TinyCC ships libc.a in /usr/lib. An explicit -L/usr/lib can
        // otherwise pull static musl into a shared object ahead of GCC's
        // sysroot. Use the same shared libc as the guest interpreter.
        if !stage.join("usr/lib/libc.so").exists() {
            self.copy(
                root.join("lib/ld-musl-x86_64.so.1"),
                root.join("usr/lib/libc.so"),
            )?;
        }
        self.run(
            Command::new("cp")
                .arg("-R")
                .arg(stage.join("usr/."))
                .arg(root.join("usr")),
        )
    }

    // Only package guest executables. Never copy a build directory or host keys.
    fn dropbear(&self, root: &Path) -> Result {
        let source = match std::env::var_os("NEOOS_DROPBEAR_DIR") {
            Some(dir) => std::path::PathBuf::from(dir),
            None if Path::new("build/dropbear/dropbear").is_file() => "build/dropbear".into(),
            None => return Ok(()),
        };
        self.mkdir(root.join("usr/sbin"))?;
        for (name, directory) in [
            ("dropbear", "usr/sbin"),
            ("dropbearkey", "usr/bin"),
            ("dbclient", "usr/bin"),
            ("scp", "usr/bin"),
        ] {
            let executable = source.join(name);
            if matches!(name, "dbclient" | "scp") && !executable.is_file() {
                continue;
            }
            let dest = root.join(directory).join(name);
            self.copy(executable, &dest)?;
            if !self.dry {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dest, fs::Permissions::from_mode(0o755))?;
            }
        }
        self.copy("userspace/init/dropbear.sh", root.join("etc/init.d/rcS"))
    }

    fn apfs_image(&self, stage: &Path, root: &Path, raw: &Path) -> Result {
        if MAC {
            // Build from a directory. Never select a device by parsing diskutil list.
            let dmg = stage.join("apfs.dmg");
            self.run(
                Command::new("hdiutil")
                    .args([
                        "create",
                        "-size",
                        "400m",
                        "-layout",
                        "NONE",
                        "-fs",
                        "APFS",
                        "-volname",
                        "untitled",
                        "-srcfolder",
                    ])
                    .arg(root)
                    .args(["-format", "UDRW"])
                    .arg(&dmg),
            )?;
            return self.run(
                Command::new("hdiutil")
                    .arg("convert")
                    .arg(dmg)
                    .args(["-format", "UDTO", "-o"])
                    .arg(raw),
            );
        }

        if !self.dry {
            fs::File::create_new(raw)?.set_len(400 * 1024 * 1024)?;
        }
        let mkfs = formatter().or_else(|| self.dry.then(|| "mkapfs".into()))
            .ok_or("APFS formatter missing. Install apfsprogs (cargo x setup) or add mkapfs or mkfs.apfs to PATH.")?;
        self.run(Command::new(mkfs).args(["-L", "untitled"]).arg(raw))?;
        if std::env::var("NEOOS_APFS_MOUNT").as_deref() != Ok("1") {
            // Keep the APFS container intact. The kernel imports the archive
            // following the container until the first native APFS checkpoint.
            let archive = stage.join("root.tar");
            self.run(
                Command::new("tar")
                    .args([
                        "--format=ustar",
                        "--owner=0",
                        "--group=0",
                        "--mode=u+rwX,go+rX,go-w",
                        "-cf",
                    ])
                    .arg(&archive)
                    .arg("-C")
                    .arg(root)
                    .arg("."),
            )?;
            if !self.dry {
                use std::io::Write;
                let mut input = fs::File::open(archive)?;
                let size = input.metadata()?.len();
                if size > 64 * 1024 * 1024 {
                    return Err("APFS boot archive exceeds 64 MiB".into());
                }
                let mut disk = fs::OpenOptions::new().append(true).open(raw)?;
                let mut header = [0u8; 512];
                header[..8].copy_from_slice(b"NEOTAR01");
                header[8..16].copy_from_slice(&size.to_le_bytes());
                disk.write_all(&header)?;
                std::io::copy(&mut input, &mut disk)?;
            }
            return Ok(());
        }
        let mount = stage.join("mount");
        self.mkdir(&mount)?;
        self.run(
            Command::new("sudo")
                .args(["mount", "-t", "apfs", "-o", "loop,rw,readwrite"])
                .arg(raw)
                .arg(&mount),
        )?;
        // Always attempt unmount after a failed copy. Never clean up a mount
        // point recursively when unmount fails.
        let copy = self.run(
            Command::new("sudo")
                .args(["cp", "-R"])
                .arg(root.join("."))
                .arg(&mount),
        );
        self.run(Command::new("sudo").arg("umount").arg(&mount))?;
        copy
    }

    pub fn image(&self) -> Result {
        if !MAC && self.fs == FileSystem::Apfs && !self.dry && formatter().is_none() {
            return Err("APFS formatter missing. Install apfsprogs (cargo x setup) or add mkapfs or mkfs.apfs to PATH.".into());
        }
        self.samples()?;
        let stage = self.work.join(format!(".xtask-image-{}", process::id()));
        if !self.dry {
            fs::create_dir(&stage)?;
        }
        let root = stage.join("root");
        self.rootfs(&root)?;
        let raw = stage.join("disk.cdr");
        match self.fs {
            FileSystem::Apfs => self.apfs_image(&stage, &root, &raw)?,
            FileSystem::Sfs => {
                if !self.dry {
                    fs::write(root.join("foo"), "test data\n")?;
                }
                self.run(
                    super::cargo()
                        .args([
                            "run",
                            "--release",
                            "--manifest-path",
                            "tools/Cargo.toml",
                            "-p",
                            "mksfs",
                            "--",
                        ])
                        .arg(&raw)
                        .arg(root),
                )?;
            }
        }
        if !self.dry && self.fs == FileSystem::Apfs {
            // Explicitly reserve the added GiB for NeoOS. Never place
            // journal records inside the APFS container or boot archive.
            use std::io::Write;
            let mut disk = fs::OpenOptions::new().append(true).open(&raw)?;
            let mut label = [0u8; 512];
            label[..8].copy_from_slice(b"NEOLOG01");
            disk.write_all(&label)?;
        }
        let qcow = stage.join("disk.qcow2");
        self.run(
            Command::new("qemu-img")
                .args(["convert", "-f", "raw"])
                .arg(&raw)
                .args(["-O", "qcow2"])
                .arg(&qcow),
        )?;
        self.run(Command::new("qemu-img").arg("resize").arg(&qcow).arg("+1G"))?;
        if !self.dry {
            if self.fs == FileSystem::Apfs {
                fs::rename(raw, self.work.join(format!("{}.backup", self.disk)))?;
            }
            fs::rename(qcow, self.work.join(&self.disk))?;
            fs::remove_dir_all(stage)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_must_stay_in_work_dir() {
        for name in ["/dev/sda", "../other", "", ".", "disk,if=virtio"] {
            assert!(
                Options::parse("image", ["--disk", name].map(String::from).into_iter()).is_err()
            );
        }
    }
}
