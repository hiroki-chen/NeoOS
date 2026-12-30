//! Alpine's APK v2 files contain gzip-compressed tar streams. Extract only
//! named payloads to stdout, never archive paths, symlinks or install scripts.
use super::{Options, Result, MAC};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const REPO: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64";
const PACKAGES: &str = include_str!("../alpine.lock");

fn packages() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    PACKAGES
        .lines()
        .filter(|s| !s.starts_with('#') && !s.is_empty())
        .map(|line| {
            let (hash, line) = line.split_once(' ').expect("missing Alpine package");
            let (apk, files) = line.split_once(' ').expect("missing Alpine paths");
            (hash, apk, files)
        })
}

fn install(apk: &Path, root: &Path, entry: &str) -> Result {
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
        && output.stdout.get(18..20) == Some(&[62, 0])
    {
        0o755
    } else {
        return Err(format!("expected an x86-64 ELF in {source}").into());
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

impl Options {
    pub fn alpine(&self, root: &Path) -> Result {
        let cache = env::var_os("NEOOS_ALPINE_CACHE")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.target.join("neoos-alpine"));
        let stage = root.parent().unwrap().join("apk");
        self.mkdir(&stage)?;
        self.mkdir(&cache)?;
        let mut fetch = Command::new("curl");
        fetch.current_dir(&stage).args([
            "--disable",
            "--fail",
            "--fail-early",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--connect-timeout",
            "20",
            "--retry",
            "2",
            "--parallel",
            "--parallel-max",
            "6",
        ]);
        let mut missing = Vec::new();
        let mut checksums = String::new();
        for (hash, apk, _) in packages() {
            checksums.push_str(&format!("{hash}  {apk}\n"));
            if cache.join(apk).is_file() {
                if !self.dry {
                    fs::copy(cache.join(apk), stage.join(apk))?;
                }
            } else {
                fetch.arg("--output").arg(apk).arg(format!("{REPO}/{apk}"));
                missing.push(apk);
            }
        }
        if !missing.is_empty() {
            self.run(&mut fetch)?;
        }
        if !self.dry {
            fs::write(stage.join("SHA256SUMS"), checksums)?;
        }
        let mut check = if MAC {
            let mut cmd = Command::new("shasum");
            cmd.args(["-a", "256"]);
            cmd
        } else {
            Command::new("sha256sum")
        };
        self.run(
            check
                .current_dir(&stage)
                .args(["--quiet", "--check", "SHA256SUMS"]),
        )?;
        eprintln!(
            "+ install {} Alpine packages into {}",
            packages().count(),
            root.display()
        );
        if self.dry {
            return Ok(());
        }
        for (_, apk, entries) in packages() {
            for entry in entries.split_ascii_whitespace() {
                install(&stage.join(apk), root, entry)?;
            }
        }
        for apk in missing {
            // Keep incomplete downloads out of the cache, including during a
            // concurrent image build. The cache may be on a separate volume.
            let part = cache.join(format!(".{apk}.{}.part", std::process::id()));
            fs::copy(stage.join(apk), &part)?;
            fs::rename(part, cache.join(apk))?;
        }
        if let Some(path) = env::var_os("MUSL_LIBC") {
            self.copy(path, root.join("lib/ld-musl-x86_64.so.1"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::path::Component;

    #[test]
    fn manifest_has_unique_local_regular_files() {
        let mut archives = HashSet::new();
        let mut paths = HashSet::new();
        for (hash, apk, entries) in packages() {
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
            "lib/ld-musl-x86_64.so.1",
            "usr/lib/libreadline.so.8",
            "usr/lib/libncursesw.so.6",
            "etc/terminfo/x/xterm-256color",
        ] {
            assert!(paths.contains(path), "missing {path}");
        }
    }
}
