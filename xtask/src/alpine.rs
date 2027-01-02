//! Alpine's APK v2 files contain gzip-compressed tar streams. Extract only
//! named payloads to stdout, never archive paths, symlinks or install scripts.
use super::{cargo, Options, Result, MAC};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const REPO: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.23/main";
const NPKG: &str = include_str!("../npkg.lock");
const AARCH64: &str = include_str!("../alpine-aarch64.lock");
const PACKAGES: &str = concat!(
    include_str!("../alpine.lock"),
    "\n",
    include_str!("../npkg.lock")
);

/// The architecture of a manifest.
#[derive(Clone, Copy)]
enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// e_machine in an ELF header.
    fn machine(self) -> [u8; 2] {
        match self {
            Self::X86_64 => [62, 0],
            Self::Aarch64 => [183, 0],
        }
    }
}

fn packages(
    manifest: &'static str,
) -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    manifest
        .lines()
        .filter(|s| !s.starts_with('#') && !s.is_empty())
        .map(|line| {
            let (hash, line) = line.split_once(' ').expect("missing Alpine package");
            let (apk, files) = line.split_once(' ').expect("missing Alpine paths");
            (hash, apk, files)
        })
}

fn install(apk: &Path, root: &Path, entry: &str, arch: Arch) -> Result {
    let (source, dest) = entry.split_once(':').unwrap_or((entry, entry));
    let output = Command::new("tar")
        .arg("-xOzf")
        .arg(apk)
        .arg(source)
        .output()?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err(format!(
            "cannot extract {source} from {}: {}",
            apk.display(),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    // The APFS boot archive accepts regular files and directories only.
    let mode = if dest.starts_with("etc/") || dest.starts_with("usr/share/") {
        0o644
    } else if output.stdout.starts_with(b"\x7fELF\x02\x01")
        && output.stdout.get(18..20) == Some(&arch.machine())
    {
        0o755
    } else {
        return Err(format!("expected an ELF for {} in {source}", arch.name()).into());
    };
    let path = root.join(dest);
    fs::create_dir_all(path.parent().unwrap())?;
    // Rename over any previously staged loader, even if it was a symlink.
    let temp = apk.with_extension("payload");
    fs::write(&temp, output.stdout)?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(mode))?;
    fs::rename(temp, path)?;
    Ok(())
}

/// Downloads files without any configuration of the user.
pub fn curl() -> Command {
    let mut cmd = Command::new("curl");
    cmd.args(["--disable", "--fail", "--silent", "--show-error"])
        .args(["--location", "--proto", "=https"])
        .args(["--connect-timeout", "20", "--retry", "2"]);
    cmd
}

/// Compares files with a list of SHA-256 sums.
pub fn check_sums() -> Command {
    // BusyBox has no --quiet.
    let mut cmd = if MAC {
        let mut cmd = Command::new("shasum");
        cmd.args(["-a", "256"]);
        cmd
    } else {
        Command::new("sha256sum")
    };
    cmd.arg("-c");
    cmd
}

impl Options {
    /// BusyBox under all its names, for the root filesystem on AArch64.
    pub fn arm_busybox(&self, root: &Path) -> Result {
        self.unpack_apks(root, AARCH64, Arch::Aarch64)?;
        let list = root.join("etc/busybox-paths.d");
        eprintln!("+ link the applets to {}/bin/busybox", root.display());
        if self.dry {
            return Ok(());
        }
        let busybox = root.join("bin/busybox");
        for name in fs::read_to_string(list.join("busybox"))?.lines() {
            let path = Path::new(name);
            if !path.components().all(|p| matches!(p, Component::Normal(_))) {
                return Err(format!("unexpected applet {name}").into());
            }
            // PID 1 is our own program.
            if name == "sbin/init" {
                continue;
            }
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::hard_link(&busybox, &path).map_err(|e| format!("link {}: {e}", path.display()))?;
        }
        Ok(fs::remove_dir_all(list)?)
    }

    pub fn alpine(&self, root: &Path) -> Result {
        self.install_apks(root, PACKAGES)?;
        if let Some(path) = env::var_os("MUSL_LIBC") {
            self.copy(path, root.join("lib/ld-musl-x86_64.so.1"))?;
        }
        Ok(())
    }

    /// Package only the files needed to update /usr on an existing guest.
    pub fn npkg(&self) -> Result {
        self.mkdir(&self.work)?;
        let stage = self
            .work
            .join(format!(".xtask-npkg-{}", std::process::id()));
        if !self.dry {
            fs::create_dir(&stage)?;
        }
        let root = stage.join("root");
        let archive = stage.join("npkg.tar.gz");
        let result = (|| -> Result {
            self.install_apks(&root, NPKG)?;
            let mut tar = Command::new("tar");
            if !MAC {
                tar.args(["--owner=0", "--group=0", "--mode=u+rwX,go+rX,go-w"]);
            }
            self.run(
                tar.arg("-czf")
                    .arg(&archive)
                    .arg("-C")
                    .arg(root.join("usr"))
                    .args(["bin/npkg", "lib/npkg", "share/npkg"]),
            )?;
            let output = self.work.join("npkg.tar.gz");
            if !self.dry {
                fs::rename(&archive, &output)?;
            }
            eprintln!("+ npkg bundle {}", output.display());
            Ok(())
        })();
        if !self.dry {
            fs::remove_dir_all(stage)?;
        }
        result
    }

    fn install_apks(&self, root: &Path, manifest: &'static str) -> Result {
        const TARGET: &str = "x86_64-unknown-linux-musl";
        self.run(
            cargo()
                .args([
                    "build",
                    "--release",
                    "--manifest-path",
                    "userspace/npkg/Cargo.toml",
                ])
                .args(["--target", TARGET, "--target-dir"])
                .arg(&self.target),
        )?;
        self.mkdir(root.join("usr/bin"))?;
        self.copy(
            self.target.join(TARGET).join("release/npkg"),
            root.join("usr/bin/npkg"),
        )?;
        // apk requires both files even for a read-only query before the first
        // privileged transaction initializes the real database.
        let empty = root.join("usr/share/npkg/empty");
        for name in ["etc/apk/world", "lib/apk/db/installed"] {
            let file = empty.join(name);
            self.mkdir(file.parent().unwrap())?;
            if !self.dry {
                fs::write(file, b"\n")?;
            }
        }
        self.unpack_apks(root, manifest, Arch::X86_64)
    }

    /// Download the packages of a manifest, verify them and extract the
    /// selected files.
    fn unpack_apks(&self, root: &Path, manifest: &'static str, arch: Arch) -> Result {
        let mut cache = env::var_os("NEOOS_ALPINE_CACHE")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.target.join("neoos-alpine"));
        // The packages of both architectures have the same names.
        if !matches!(arch, Arch::X86_64) {
            cache.push(arch.name());
        }
        let stage = root.parent().unwrap().join("apk");
        self.mkdir(&stage)?;
        self.mkdir(&cache)?;
        let mut fetch = curl();
        fetch
            .current_dir(&stage)
            .args(["--fail-early", "--parallel", "--parallel-max", "6"]);
        let mut missing = Vec::new();
        let mut checksums = String::new();
        for (hash, apk, _) in packages(manifest) {
            checksums.push_str(&format!("{hash}  {apk}\n"));
            if cache.join(apk).is_file() {
                if !self.dry {
                    fs::copy(cache.join(apk), stage.join(apk))?;
                }
            } else {
                fetch
                    .arg("--output")
                    .arg(apk)
                    .arg(format!("{REPO}/{}/{apk}", arch.name()));
                missing.push(apk);
            }
        }
        if !missing.is_empty() {
            self.run(&mut fetch)?;
        }
        if !self.dry {
            fs::write(stage.join("SHA256SUMS"), checksums)?;
        }
        self.run(check_sums().current_dir(&stage).arg("SHA256SUMS"))?;
        eprintln!(
            "+ install {} Alpine packages into {}",
            packages(manifest).count(),
            root.display()
        );
        if self.dry {
            return Ok(());
        }
        for (_, apk, entries) in packages(manifest) {
            for entry in entries.split_ascii_whitespace() {
                install(&stage.join(apk), root, entry, arch)?;
            }
        }
        for apk in missing {
            // Keep incomplete downloads out of the cache, including during a
            // concurrent image build. The cache may be on a separate volume.
            let part = cache.join(format!(".{apk}.{}.part", std::process::id()));
            fs::copy(stage.join(apk), &part)?;
            fs::rename(part, cache.join(apk))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn aarch64_has_busybox() {
        let files: Vec<_> = packages(AARCH64).collect();
        assert!(files.iter().all(|(hash, ..)| hash.len() == 64));
        let installs = |dest| files.iter().any(|(_, _, list)| list.ends_with(dest));
        assert!(installs(":bin/busybox") && installs("etc/busybox-paths.d/busybox"));
    }

    #[test]
    fn manifest_has_unique_local_regular_files() {
        let mut archives = HashSet::new();
        let mut paths = HashSet::new();
        for (hash, apk, entries) in packages(PACKAGES) {
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(apk.ends_with(".apk") && !apk.contains('/') && archives.insert(apk));
            for entry in entries.split_ascii_whitespace() {
                let (source, dest) = entry.split_once(':').unwrap_or((entry, entry));
                for name in [source, dest] {
                    assert!(Path::new(name)
                        .components()
                        .all(|p| matches!(p, Component::Normal(_))));
                }
                assert!(paths.insert(dest), "duplicate destination {dest}");
                assert!(!matches!(
                    dest.rsplit('/').next().unwrap(),
                    "login" | "passwd" | "su" | "sudo" | "shadow" | "group" | "init"
                ));
            }
        }
        for path in [
            "bin/bash",
            "usr/lib/npkg/apk",
            "usr/lib/npkg/libapk.so.3.0.0",
            "usr/share/npkg/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub",
            "lib/ld-musl-x86_64.so.1",
            "usr/lib/libreadline.so.8",
            "usr/lib/libncursesw.so.6",
            "etc/terminfo/x/xterm-256color",
        ] {
            assert!(paths.contains(path), "missing {path}");
        }
    }
}
