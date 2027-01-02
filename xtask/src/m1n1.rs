//! The boot object for a Mac: our m1n1 with NeoOS attached.
use super::{Options, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

/// Our fork, which has a console for the built-in keyboard and loads NeoOS
/// from a FAT32 volume.
const REPOSITORY: &str = "https://github.com/hiroki-chen/m1n1";
const BRANCH: &str = "local-console-j716s";

impl Options {
    /// Build NeoOS and m1n1, and join them in WORK_DIR/apple/m1n1-neoos.bin.
    pub fn m1n1_image(&self) -> Result {
        // Updating m1n1 needs the network, so fail before the long build.
        let source = self.m1n1_source()?;
        self.arm("build")?;
        let jobs = thread::available_parallelism().map_or(1, |n| n.get());
        // BUILDSTD compiles the Rust library with the toolchain of NeoOS,
        // which has its source but not m1n1's target.
        self.run(
            Command::new("make")
                .arg("-C")
                .arg(&source)
                .arg(format!("-j{jobs}"))
                .args(["LOCAL_CONSOLE=1", "LOCAL_FAT=1", "BUILDSTD=1"]),
        )?;
        // The firmware limits the size of a boot object, and the RAM disk with
        // BusyBox would exceed it.
        let attached = self.work.join("attached");
        self.mkdir(&attached)?;
        for (from, to) in [
            ("Image", "Image"),
            ("neoos.dtb", "neoos.dtb"),
            ("initrd-min", "initrd"),
        ] {
            self.copy(self.work.join(from), attached.join(to))?;
        }
        let image = self.work.join("m1n1-neoos.bin");
        // The script of the fork knows the payload format and the limit.
        self.run(
            Command::new("python3")
                .arg(source.join("pack.py"))
                .arg(source.join("build/m1n1.bin"))
                .arg(&attached)
                .arg(&image),
        )?;
        let work = self.work.display();
        println!("Boot object for kmutil: {}", image.display());
        println!("Files for the NEOBOOT volume: Image, neoos.dtb and initrd in {work}");
        Ok(())
    }

    /// The tree to build. Only our own clone follows the branch.
    fn m1n1_source(&self) -> Result<PathBuf> {
        if let Some(path) = &self.m1n1 {
            if !path.join("pack.py").is_file() {
                return Err(format!("{} is not a tree of our m1n1 fork", path.display()).into());
            }
            return Ok(path.clone());
        }
        let path = self.work.join("m1n1");
        let mut git = Command::new("git");
        if path.exists() {
            let branch = current_branch(&path)?;
            if branch != BRANCH {
                return Err(format!(
                    "{} is on the branch {branch:?} instead of {BRANCH}. Use --m1n1 to build it, or move it away",
                    path.display()
                )
                .into());
            }
            // This fails rather than discard changes to the clone.
            git = git_in(&path);
            git.args(["pull", "--ff-only", REPOSITORY, BRANCH]);
        } else {
            git.args(["clone", "--single-branch", "--branch", BRANCH, REPOSITORY])
                .arg(&path);
        }
        self.run(&mut git)?;
        Ok(path)
    }
}

/// Git for the repository at this path. Without --git-dir it would fall back
/// to one around it, which is NeoOS itself.
fn git_in(path: &Path) -> Command {
    let mut git = Command::new("git");
    git.arg("-C").arg(path).arg("--git-dir=.git");
    git
}

fn current_branch(path: &Path) -> Result<String> {
    let output = git_in(path)
        .args(["symbolic-ref", "--short", "HEAD"])
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{} is not a clone of m1n1: {error}", path.display()).into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Platform;
    use std::{fs, process};

    fn options(args: &[&str]) -> Result<Options> {
        Options::parse("m1n1", args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn the_source_tree_can_be_chosen() {
        let opts = options(&["--dry-run"]).unwrap();
        assert!(opts.platform == Platform::Apple && opts.work.ends_with("apple"));
        // A debug kernel exceeds the size limit.
        assert!(opts.release);
        opts.execute("m1n1").unwrap();
        let opts = options(&["--m1n1", "xtask"]).unwrap();
        let err = opts.m1n1_source().unwrap_err().to_string();
        assert!(err.contains("xtask is not a tree of our m1n1 fork"));
        let other = options(&["--platform", "aarch64"]).unwrap();
        assert!(other.execute("m1n1").is_err());
        assert!(Options::parse("build", ["--m1n1".into(), "x".into()].into_iter()).is_err());
    }

    /// Only the clone that this made may be pulled into.
    #[test]
    fn other_directories_are_not_updated() {
        // Inside of the NeoOS repository, like the real one.
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target")
            .join(format!("xtask m1n1 {}", process::id()));
        let path = dir.join("m1n1");
        fs::create_dir_all(&path).unwrap();
        let mut opts = options(&["--dry-run"]).unwrap();
        opts.work = dir.clone();
        opts.m1n1 = None;
        let source = || opts.m1n1_source().map_err(|e| e.to_string());
        let plain = source();
        let git = |args: &[&str]| {
            let status = Command::new("git").arg("-C").arg(&path).args(args).status();
            assert!(status.unwrap().success());
        };
        git(&["init", "--quiet", "--initial-branch", "main"]);
        let other = source();
        git(&["symbolic-ref", "HEAD", &format!("refs/heads/{BRANCH}")]);
        let ours = source();
        fs::remove_dir_all(&dir).unwrap();
        assert!(plain.unwrap_err().contains("is not a clone of m1n1"));
        assert!(other.unwrap_err().contains("is on the branch \"main\""));
        assert_eq!(ours.unwrap(), path);
    }
}
