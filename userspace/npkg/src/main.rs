//! System-wide Alpine packages on NeoOS. Only apk writes the package database.
mod check;
mod links;

use serde::Deserialize;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::DirBuilder;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const ROOT: &str = "/usr/local/npkg/root";
const LINKS: &str = "/usr/local/bin";
const LAUNCHER: &str = "/usr/bin/npkg";
const BACKEND: &str = "/usr/lib/npkg";
const SHARE: &str = "/usr/share/npkg";
const LOADER: &str = "/lib/ld-musl-x86_64.so.1";
const REPO: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.23";
const BINS: [&str; 4] = ["usr/bin", "bin", "usr/sbin", "sbin"];
const SAFE: [&str; 2] = ["--no-scripts", "--no-commit-hooks"];
const CACHE: [&str; 2] = ["--cache-predownload", "--cache-packages"];
const FIELDS: &str =
    "name,version,arch,description,url,license,depends,provides,status,installed-size,file-size";
const HELP: &str = "\
Usage: npkg [--offline] COMMAND [ARG ...]
  update                  Refresh signed Alpine v3.23 main and community indexes
  index                   Show local index files and package counts
  search PATTERN          Search the repositories
  info PACKAGE            Show package metadata
  deps PACKAGE            Resolve direct and transitive dependencies
  check PACKAGE           Check host ABI, install plan and installed executables
  install PACKAGE ...     Install packages and dependencies (alias: add)
  remove PACKAGE ...      Remove packages and unused dependencies (alias: del)
  upgrade                 Upgrade installed packages
  link [--verbose]        Refresh commands, libraries, modules and shared data
                          Use --verbose to list skipped paths and conflicts
  list                    List installed packages
  files PACKAGE           List installed files
  run COMMAND [ARG ...]   Run a packaged command with its private libraries

Use sudo for update, install, remove, upgrade and link. Queries and run are open to all.
Packages live in /usr/local/npkg/root. Install scripts and commit hooks are disabled.";

fn valid_package(s: &str) -> bool {
    s.as_bytes()
        .first()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && !s.ends_with(".apk")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+_.-".contains(&b))
}

fn validate(action: &str, args: &[String]) -> Result {
    match action {
        "update" | "upgrade" | "link" | "list" | "index" if args.is_empty() => return Ok(()),
        "link" if args == ["--verbose"] => return Ok(()),
        "search" if args.len() == 1 && !args[0].is_empty() => return Ok(()),
        "install" | "add" | "remove" | "del" if !args.is_empty() => (),
        "info" | "files" | "deps" | "check" if args.len() == 1 => (),
        _ => return Err(format!("invalid command or arguments for '{action}'\n{HELP}").into()),
    }
    for name in args {
        if !valid_package(name) {
            return Err(format!("expected a repository package name, got '{name}'").into());
        }
    }
    Ok(())
}

fn access(action: &str, uid: u32) -> Result<bool> {
    let writable = match action {
        "search" | "info" | "deps" | "check" | "list" | "files" | "run" | "index" => false,
        "update" | "add" | "install" | "del" | "remove" | "upgrade" | "link" => true,
        _ => return Err("unknown command".into()),
    };
    if writable && uid != 0 {
        return Err(format!("'{action}' requires root. Use sudo npkg {action}").into());
    }
    Ok(writable)
}

// Only called for root transactions. Check every ancestor before creating
// children, including when merging into an existing include directory.
fn trusted_dir(path: &Path, create: bool) -> io::Result<bool> {
    let meta = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
            match DirBuilder::new().mode(0o755).create(path) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                other => other?,
            }
            path.symlink_metadata()?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    // SAFETY: geteuid takes no arguments and always succeeds.
    Ok(meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o023 == 1)
}

fn system_dir(path: &Path) -> Result {
    let mut dir = PathBuf::new();
    for part in path.components() {
        dir.push(part);
        if !trusted_dir(&dir, true)? {
            return Err(format!("unsafe system directory {}", dir.display()).into());
        }
    }
    Ok(())
}

fn libraries(root: &Path) -> Result<OsString> {
    Ok(env::join_paths([root.join("usr/lib"), root.join("lib")])?)
}

fn command_path(root: &Path, name: &OsStr) -> Option<PathBuf> {
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty() || bytes.starts_with(b".") || bytes.contains(&b'/') {
        return None;
    }
    BINS.iter()
        .map(|dir| root.join(dir).join(name))
        .find(|file| {
            file.metadata()
                .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
                && file.canonicalize().is_ok_and(|path| path.starts_with(root))
        })
}

fn launch(name: &OsStr, args: &[OsString]) -> Result {
    let root = Path::new(ROOT);
    let path = command_path(root, name)
        .ok_or_else(|| format!("no installed command named {}", name.to_string_lossy()))?;
    let old = env::var_os("PATH").unwrap_or_default();
    let paths = BINS
        .iter()
        .map(|dir| root.join(dir))
        .chain(env::split_paths(&old));
    Err(Command::new(path)
        .env("PATH", env::join_paths(paths)?)
        .env("LD_LIBRARY_PATH", libraries(root)?)
        .args(args)
        .exec()
        .into())
}

fn index_file(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|s| s.strip_prefix("APKINDEX."))
        .and_then(|s| s.strip_suffix(".tar.gz"))
        .is_some_and(|id| id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

struct Manager {
    root: PathBuf,
    offline: bool,
    indexes: Vec<PathBuf>,
    writable: bool,
}

impl Manager {
    fn open(action: &str, offline: bool) -> Result<Self> {
        // SAFETY: geteuid takes no arguments and always succeeds.
        let writable = access(action, unsafe { libc::geteuid() })?;
        if env::consts::ARCH != "x86_64" || !Path::new(LOADER).is_file() {
            return Err(format!("requires x86_64 with musl at {LOADER}").into());
        }
        if !Path::new(BACKEND).join("apk").is_file() {
            return Err(format!("missing apk backend in {BACKEND}").into());
        }
        if action == "update" && offline {
            return Err("refreshing indexes requires a network connection".into());
        }
        let mut root = PathBuf::from(ROOT);
        if writable {
            // The command is single-threaded and only changes its own umask.
            unsafe {
                libc::umask(0o022);
            }
            system_dir(&root)?;
            system_dir(Path::new(LINKS))?;
        }
        let initialized = root.join("lib/apk/db/installed").try_exists()?;
        let empty = !writable && !initialized;
        if empty {
            // Before the first update, let ordinary users resolve against an
            // empty read-only database with repository indexes held in memory.
            root = Path::new(SHARE).join("empty");
        }
        let mut indexes = Vec::new();
        if !writable && initialized {
            let cache = root.join("var/cache/apk");
            if cache.try_exists()? {
                for entry in cache.read_dir()? {
                    let entry = entry?;
                    if index_file(&entry.file_name()) && entry.file_type()?.is_file() {
                        indexes.push(entry.path());
                    }
                }
                indexes.sort();
            }
        }
        if offline && indexes.is_empty() && matches!(action, "search" | "info" | "deps" | "check") {
            return Err("no local indexes. Run sudo npkg update while online".into());
        }
        let manager = Self {
            root,
            offline,
            writable,
            indexes,
        };
        if writable && !initialized {
            success(
                manager
                    .local()
                    .arg("add")
                    .args(SAFE)
                    .args(["--initdb", "-q"]),
            )?;
        }
        Ok(manager)
    }

    // Keep the backend and the trust anchor outside the managed root. Local
    // database operations also work before the first repository refresh.
    fn local(&self) -> Command {
        let engine = Path::new(BACKEND);
        let mut cmd = Command::new(engine.join("apk"));
        cmd.env("PATH", "/usr/bin:/bin")
            .env_remove("LD_PRELOAD")
            .env("LD_LIBRARY_PATH", engine)
            .arg("--root")
            .arg(&self.root)
            .args(["--arch", "x86_64", "--keys-dir"])
            .arg(Path::new(SHARE).join("keys"))
            .args([
                "--repositories-file",
                "/dev/null",
                "--no-progress",
                "--no-network",
            ]);
        cmd
    }

    fn repo(&self) -> Command {
        let mut cmd = self.local();
        if !self.writable {
            cmd.arg("--no-cache");
            // Treat signed local indexes as file repositories. apk masks
            // uncached packages from network repositories in offline mode,
            // which would incorrectly hide dependencies of new packages.
            if !self.indexes.is_empty() {
                for index in &self.indexes {
                    cmd.arg("-X").arg(index);
                }
                return cmd;
            }
        }
        if !self.offline {
            cmd.arg("--network");
        }
        for repo in ["main", "community"] {
            cmd.arg("-X").arg(format!("{REPO}/{repo}"));
        }
        cmd
    }

    fn execute(&self, action: &str, args: &[String]) -> Result {
        match action {
            "list" => success(self.local().args(["list", "--installed"])),
            "files" => success(self.local().args(["info", "--contents", "--"]).args(args)),
            "index" => {
                if self.indexes.is_empty() {
                    println!("No local indexes. Run sudo npkg update to download them.");
                    return Ok(());
                }
                for path in &self.indexes {
                    let meta = path.metadata()?;
                    println!("{}  {} KiB", path.display(), meta.len().div_ceil(1024));
                }
                success(self.repo().arg("stats"))
            }
            "update" => success(self.repo().arg("update")),
            "link" => self.refresh_links(!args.is_empty()),
            "search" => success(self.repo().args(["search", "--"]).args(args)),
            "info" => self.info(&args[0]),
            "deps" | "check" => self.resolve(&args[0], action == "check"),
            _ => {
                let result = match action {
                    "add" | "install" => success(
                        self.repo()
                            .arg("add")
                            .args(SAFE)
                            .args(CACHE)
                            .arg("--")
                            .args(args),
                    ),
                    "del" | "remove" => {
                        success(self.local().arg("del").args(SAFE).arg("--").args(args))
                    }
                    "upgrade" => success(
                        self.repo()
                            .arg("upgrade")
                            .args(SAFE)
                            .arg("--no-preupgrade")
                            .args(CACHE),
                    ),
                    _ => unreachable!(),
                };
                // apk can partially apply a transaction before an I/O failure.
                result.and(self.refresh_links(false))
            }
        }
    }
}

fn success(cmd: &mut Command) -> Result {
    let status = cmd.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("apk failed ({status})").into())
    }
}

#[derive(Deserialize)]
struct Files {
    #[serde(default)]
    contents: Vec<String>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    arch: String,
    #[serde(default)]
    depends: Vec<String>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    status: Vec<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    license: String,
    #[serde(default, rename = "installed-size")]
    installed_size: u64,
    #[serde(default, rename = "file-size")]
    file_size: u64,
}

impl Manager {
    fn installed_files(&self, name: &str) -> Result<impl Iterator<Item = String>> {
        let query = self
            .local()
            .args([
                "query",
                "--installed",
                "--format",
                "json",
                "--fields",
                "contents",
                "--",
                name,
            ])
            .stderr(Stdio::inherit())
            .output()?;
        if !query.status.success() {
            return Err("cannot list installed files".into());
        }
        let packages: Vec<Files> = serde_json::from_slice(&query.stdout)?;
        Ok(packages.into_iter().flat_map(|p| p.contents))
    }

    fn query(&self, options: &[&str], name: &str) -> Result<Vec<Package>> {
        let result = self
            .repo()
            .args(["query", "--format", "json", "--fields", FIELDS])
            .args(options)
            .args(["--", name])
            .stderr(Stdio::inherit())
            .output()?;
        if !matches!(result.status.code(), Some(0 | 1)) {
            return Err(
                "package query failed. Check npkg index and run sudo npkg update to refresh it"
                    .into(),
            );
        }
        Ok(serde_json::from_slice(&result.stdout)?)
    }

    fn identify(&self, name: &str) -> Result<Package> {
        if let Some(package) = self
            .query(&["--match", "name"], name)?
            .into_iter()
            .find(|p| p.name == name)
        {
            return Ok(package);
        }
        let provided = format!("cmd:{name}");
        let mut providers = self
            .query(&["--match", "provides"], &provided)?
            .into_iter()
            .filter(|p| {
                p.provides
                    .iter()
                    .any(|s| s.split('=').next() == Some(&provided))
            })
            .collect::<Vec<_>>();
        if providers.len() == 1 {
            let package = providers.remove(0);
            println!("Command {name} is provided by package {}.", package.name);
            return Ok(package);
        }
        if !providers.is_empty() {
            let names = providers
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "command '{name}' has multiple providers ({names}). Use a package name"
            )
            .into());
        }
        Err(format!(
            "no package or command named '{name}'. Try npkg search '*{name}*' or sudo npkg update"
        )
        .into())
    }

    fn info(&self, name: &str) -> Result {
        let p = self.identify(name)?;
        println!("{}-{}  [{}]", p.name, p.version, p.arch);
        println!("Description: {}", p.description);
        println!("URL: {}", p.url);
        println!("License: {}", p.license);
        println!("Installed size: {} KiB", p.installed_size.div_ceil(1024));
        println!("Download size: {} KiB", p.file_size.div_ceil(1024));
        println!("Direct dependencies: {}", p.depends.join(" "));
        println!("Provides: {}", p.provides.join(" "));
        println!(
            "Status: {}",
            if p.status.is_empty() {
                "not installed".into()
            } else {
                p.status.join(" ")
            }
        );
        println!("Install with sudo npkg install {}", p.name);
        Ok(())
    }

    fn resolve(&self, name: &str, check: bool) -> Result {
        let package = self.identify(name)?;
        let name = package.name.as_str();
        let plan = self
            .repo()
            .args([
                "query",
                "--recursive",
                "--format",
                "json",
                "--fields",
                "name,version,arch,depends,status,provides",
                "--",
                name,
            ])
            .stderr(Stdio::inherit())
            .output()?;
        // apk 3 can return 1 with a pending plan. Require an exact package
        // match in the result even for exit status zero.
        if !matches!(plan.status.code(), Some(0 | 1)) {
            return Err(format!("dependency query failed ({})", plan.status).into());
        }
        let all: Vec<Package> = serde_json::from_slice(&plan.stdout)?;
        let pkg = all
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| format!("cannot resolve {name}"))?;
        let commands: Vec<_> = pkg
            .provides
            .iter()
            .filter_map(|p| p.strip_prefix("cmd:"))
            .map(|p| p.split('=').next().unwrap())
            .collect();
        println!("{}-{}  [{}]", pkg.name, pkg.version, pkg.arch);
        println!("Direct dependencies: {}", pkg.depends.join(" "));
        println!("Commands: {}", commands.join(" "));
        println!("Resolved packages:");
        for p in &all {
            let status = if p.status.is_empty() {
                "needed".into()
            } else {
                p.status.join(" ")
            };
            println!("  {}-{}  {status}", p.name, p.version);
        }
        if check {
            self.check_package(pkg, &all)?;
        }
        Ok(())
    }
}

fn run() -> Result {
    let mut args = env::args_os();
    let exe = PathBuf::from(args.next().ok_or("missing argv[0]")?);
    let name = exe.file_name().ok_or("missing command name")?;
    let mut args = args.collect::<Vec<_>>();
    if name != "npkg" {
        return launch(name, &args);
    }
    let offline = args.first().is_some_and(|arg| arg == "--offline");
    if offline {
        args.remove(0);
    }
    let action = args
        .first()
        .map(|a| a.to_str().ok_or("invalid command"))
        .transpose()?
        .unwrap_or("help");
    match action {
        "help" | "--help" | "-h" => {
            println!("{HELP}");
            Ok(())
        }
        "--version" => {
            println!("npkg {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "run" => launch(args.get(1).ok_or("expected a command")?, &args[2..]),
        _ => {
            let names = args[1..]
                .iter()
                .map(|s| s.to_str().map(String::from).ok_or("invalid name"))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            validate(action, &names)?;
            Manager::open(action, offline)?.execute(action, &names)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("npkg: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_completed_indexes_from_the_package_cache() {
        assert!(index_file(OsStr::new("APKINDEX.ab19bef5.tar.gz")));
        for name in [
            "APKINDEX.1234.tar.gz",
            "APKINDEX.12345678.tar.gz.part",
            "foo.apk",
        ] {
            assert!(!index_file(OsStr::new(name)));
        }
    }

    #[test]
    fn privilege_boundary_includes_aliases() {
        for op in [
            "install", "add", "remove", "del", "update", "upgrade", "link",
        ] {
            assert!(access(op, 1000).is_err());
            assert!(access(op, 0).unwrap());
        }
        for op in [
            "search", "info", "deps", "check", "files", "list", "run", "index",
        ] {
            assert!(!access(op, 1000).unwrap());
            assert!(!access(op, 0).unwrap());
        }
        assert!(access("unknown", 0).is_err());
    }

    #[test]
    fn only_repository_names_can_reach_transactions() {
        for name in [
            "",
            "--allow-untrusted",
            "a b",
            "bad\\name",
            "../rg",
            "foo.apk",
            "a;echo",
            "a=1",
        ] {
            assert!(validate("install", &[name.to_owned()]).is_err());
        }
        assert!(validate("add", &["libstdc++".into(), "python3".into()]).is_ok());
        assert!(validate("check", &[]).is_err());
        assert!(validate("upgrade", &["-U".into()]).is_err());
        assert!(validate("link", &[]).is_ok());
        assert!(validate("link", &["--verbose".into()]).is_ok());
        assert!(validate("link", &["/tmp".into()]).is_err());
        assert!(validate("search", &["*sql*".into()]).is_ok());
    }
}
