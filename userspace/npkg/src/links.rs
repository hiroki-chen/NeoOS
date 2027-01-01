//! Publish selected files from the installed APK inventory. Keep ownership
//! records outside the APK root so a package cannot claim an existing file.
use super::{command_path, trusted_dir, Manager, Result, BINS, LAUNCHER, LINKS, LOADER};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Component, Path, PathBuf};

const GCC_USR: &str = "usr/local/gcc95/sysroot/usr";
const MUSL_NAME: &str = "usr/lib/libc.musl-x86_64.so.1";
const MUSL_PATH: &str = "etc/ld-musl-x86_64.path";
const CXX_DIR: &str = "usr/local/npkg/cxx-runtime";
const CXX_LIBS: [&str; 2] = ["libstdc++.so.6", "libgcc_s.so.1"];
type Links = BTreeMap<PathBuf, PathBuf>;

impl Manager {
    pub(super) fn refresh_links(&self, verbose: bool) -> Result {
        let dir = self.root.parent().unwrap();
        // apk releases its database lock before we update the links.
        let lock = File::options()
            .create(true)
            .append(true)
            .open(dir.join("links.lock"))?;
        lock.lock()?;
        let mut report = Report {
            verbose,
            ..Report::default()
        };
        refresh(
            Path::new("/"),
            &self.root,
            self.installed_files("*")?,
            &mut report,
        )?;
        println!(
            "npkg links: {} created, {} unchanged, {} removed, {} skipped",
            report.created, report.kept, report.removed, report.skipped
        );
        if report.skipped > 0 && !verbose {
            println!("Run sudo npkg link --verbose to see skipped paths.");
        }
        Ok(())
    }
}

#[derive(Default)]
struct Report {
    verbose: bool,
    created: usize,
    kept: usize,
    removed: usize,
    skipped: usize,
}

impl Report {
    fn skip(&mut self, path: &Path, reason: &str) {
        self.skipped += 1;
        if self.verbose {
            eprintln!("npkg: skipping {} ({reason})", path.display());
        }
    }
}

fn normal(path: &Path) -> bool {
    path.components().all(|c| matches!(c, Component::Normal(_)))
        && path
            .file_name()
            .is_some_and(|name| !name.as_encoded_bytes().starts_with(b"."))
}

fn command(path: &Path) -> bool {
    normal(path)
        && path.file_name().unwrap() != "npkg"
        && path
            .parent()
            .is_some_and(|parent| BINS.iter().any(|dir| parent == Path::new(dir)))
}

// Merge installed files individually. A shared directory may have several
// owners, including the base image. Never publish into npkg's own backend,
// keys or empty APK database.
fn export_path(path: &Path) -> Option<&Path> {
    if !normal(path) || path.starts_with("usr/lib/npkg") || path.starts_with("usr/share/npkg") {
        return None;
    }
    let rel = path.strip_prefix("usr").unwrap_or(path);
    let parent = path.parent()?;
    if parent.starts_with("usr/include")
        || parent.starts_with("usr/share")
        || parent.starts_with("usr/libexec")
        || (parent.starts_with("usr/lib") && parent != Path::new("usr/lib"))
    {
        return Some(rel);
    }
    // Only ordinary linkable libraries belong in the global loader path.
    let name = rel.file_name()?.to_str()?;
    if rel.parent()? != Path::new("lib") || !name.starts_with("lib") {
        return None;
    }
    let stem = name.split_once('.')?.0;
    if matches!(
        stem,
        "libc" | "libm" | "libpthread" | "libdl" | "librt" | "libresolv" | "libutil" | "libxnet"
    ) {
        return None;
    }
    (name.ends_with(".a") || name.ends_with(".so") || name.contains(".so.")).then_some(rel)
}

// A pre-existing directory can be shared. Never create or remove a link
// through a symlink or a directory controlled by another user.
fn directory(base: &Path, rel: &Path, create: bool) -> io::Result<bool> {
    let mut path = base.to_owned();
    for part in rel.components() {
        let Component::Normal(name) = part else {
            return Ok(false);
        };
        path.push(name);
        if !trusted_dir(&path, create)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn local_bin() -> &'static Path {
    Path::new(LINKS).strip_prefix("/").unwrap()
}

// Keep the launcher for its private library path, also at the absolute
// path used by shebangs and programs that bypass PATH.
fn plan_command(
    base: &Path,
    root: &Path,
    source: &Path,
    wanted: &mut Links,
    report: &mut Report,
) -> Result {
    let name = source.file_name().unwrap();
    // The launcher resolves a name in BINS order. Don't publish an alias
    // that would silently select a different executable.
    if command_path(root, name).as_deref() != Some(root.join(source).as_path()) {
        report.skip(source, "another packaged command takes precedence");
        return Ok(());
    }
    // A system directory can precede /usr/local/bin in the login PATH.
    // Adding an alias there must not shadow a locally installed command.
    for bin in BINS.iter().map(Path::new).chain([local_bin()]) {
        let path = base.join(bin).join(name);
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(meta) if meta.is_symlink() && path.read_link()? == Path::new(LAUNCHER) => (),
            Ok(_) => {
                report.skip(&path, "system command takes precedence");
                return Ok(());
            }
        }
    }
    wanted.insert(source.to_owned(), LAUNCHER.into());
    wanted.insert(local_bin().join(name), LAUNCHER.into());
    Ok(())
}

fn plan(
    base: &Path,
    root: &Path,
    files: impl Iterator<Item = String>,
    report: &mut Report,
) -> Result<Links> {
    let gcc = directory(base, Path::new(GCC_USR), false)?;
    let mut wanted = Links::new();
    let mut sources = BTreeMap::new();
    // SAFETY: geteuid takes no arguments and always succeeds.
    let uid = unsafe { libc::geteuid() };
    for source in files {
        let source = Path::new(&source);
        let rel = export_path(source);
        if rel.is_none() && !command(source) {
            continue;
        }
        let parent = source.parent().unwrap();
        if !sources.contains_key(parent) {
            sources.insert(parent.to_owned(), directory(root, parent, false)?);
        }
        if !sources[parent] {
            report.skip(source, "missing or unsafe package directory");
            continue;
        }
        let file = root.join(source);
        let Ok(mut meta) = file.symlink_metadata() else {
            report.skip(&file, "missing or unreadable package file");
            continue;
        };
        if meta.is_dir() {
            continue;
        }
        // Parent directories are already verified. Only symlinks need a
        // full canonicalization, which is costly for large data trees.
        if meta.is_symlink() {
            let Ok(real) = file.canonicalize() else {
                report.skip(&file, "unresolved package symlink");
                continue;
            };
            let Some(parent) = real.strip_prefix(root).ok().and_then(Path::parent) else {
                report.skip(&file, "package symlink leaves the managed tree");
                continue;
            };
            if !directory(root, parent, false)? {
                report.skip(&file, "unsafe symlink target directory");
                continue;
            }
            meta = real.symlink_metadata()?;
        }
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o6022 != 0 {
            report.skip(&file, "unsupported file type, owner or permissions");
            continue;
        }
        let Some(rel) = rel else {
            if meta.mode() & 0o111 != 0 {
                plan_command(base, root, source, &mut wanted, report)?;
            } else {
                report.skip(&file, "command is not executable");
            }
            continue;
        };
        wanted.insert(Path::new("usr").join(rel), source.to_owned());
        if gcc && (rel.starts_with("include") || rel.parent() == Some(Path::new("lib"))) {
            wanted.insert(Path::new(GCC_USR).join(rel), source.to_owned());
        }
    }
    // TinyCC looks up DT_NEEDED names in /usr/lib at link time. On musl
    // the system interpreter already provides the C library.
    if base.join("usr/bin/tcc").is_file()
        && wanted.keys().any(|p| {
            p.parent() == Some(Path::new("usr/lib")) && p.extension().is_some_and(|e| e == "so")
        })
    {
        wanted.insert(MUSL_NAME.into(), LOADER.into());
    }
    Ok(wanted)
}

// Generated Makefiles call CMake by absolute path, bypassing the npkg
// launcher. GCC 9.5's private lib64 can precede /usr/lib in musl's path.
// Give only the two runtime SONAMEs priority, never the whole APK tree.
fn plan_runtime(base: &Path, previous: &Links, wanted: &mut Links) -> Result<Option<String>> {
    let installed = wanted.contains_key(Path::new("usr/lib/libstdc++.so.6"));
    let managed = previous.keys().any(|p| p.starts_with(CXX_DIR));
    if (!installed && !managed) || !directory(base, Path::new("etc"), false)? {
        return Ok(None);
    }
    let config = base.join(MUSL_PATH);
    let meta = match config.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    // SAFETY: geteuid takes no arguments and always succeeds.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(format!("unsafe loader configuration {}", config.display()).into());
    }
    let current = fs::read_to_string(config)?;
    let prefix = format!("/{CXX_DIR}\n");
    let original = current.strip_prefix(&prefix).unwrap_or(&current);
    let mut conflict = false;
    for entry in original.split([':', '\n']).map(Path::new) {
        if entry == Path::new("/usr/lib") {
            break;
        }
        if let Ok(dir) = entry.strip_prefix("/usr/local/gcc95") {
            if (dir == Path::new("lib64") || dir == Path::new("lib"))
                && base
                    .join("usr/local/gcc95")
                    .join(dir)
                    .join(CXX_LIBS[0])
                    .is_file()
            {
                conflict = true;
                break;
            }
        }
    }
    if installed && conflict {
        for soname in CXX_LIBS {
            if let Some(source) = wanted.get(&Path::new("usr/lib").join(soname)) {
                wanted.insert(Path::new(CXX_DIR).join(soname), source.clone());
            }
        }
        if !current.split([':', '\n']).any(|p| p == prefix.trim_end()) {
            return Ok(Some(prefix + &current));
        }
    } else if managed && original != current {
        return Ok(Some(original.to_owned()));
    }
    Ok(None)
}

fn check_runtime(base: &Path, wanted: &Links, owned: &Links) -> Result {
    // Never add an untrusted directory or unrelated files to musl's path.
    let mut links = wanted.keys().filter(|p| p.starts_with(CXX_DIR)).peekable();
    if links.peek().is_none() {
        return Ok(());
    }
    if !directory(base, Path::new(CXX_DIR), false)? || links.any(|p| !owned.contains_key(p)) {
        return Err("cannot publish the npkg C++ runtime links".into());
    }
    for entry in base.join(CXX_DIR).read_dir()? {
        if !owned.contains_key(&Path::new(CXX_DIR).join(entry?.file_name())) {
            return Err("unexpected file in the npkg C++ runtime directory".into());
        }
    }
    Ok(())
}

fn valid_record(dest: &Path, source: &Path) -> bool {
    if source == Path::new(LAUNCHER) {
        return command(dest)
            || (normal(dest)
                && dest.parent() == Some(local_bin())
                && dest.file_name().unwrap() != "npkg");
    }
    (dest == Path::new(MUSL_NAME) && source == Path::new(LOADER))
        || export_path(source).is_some_and(|rel| {
            dest == Path::new("usr").join(rel)
                || ((rel.starts_with("include") || rel.parent() == Some(Path::new("lib")))
                    && dest == Path::new(GCC_USR).join(rel))
                || CXX_LIBS.iter().any(|lib| {
                    rel == Path::new("lib").join(lib) && dest == Path::new(CXX_DIR).join(lib)
                })
        })
}

fn refresh(
    base: &Path,
    root: &Path,
    files: impl Iterator<Item = String>,
    report: &mut Report,
) -> Result {
    let state = root.parent().unwrap().join("dev-links.json");
    let previous: Links = match fs::read(&state) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(e) if e.kind() == ErrorKind::NotFound => Links::new(),
        Err(e) => return Err(e.into()),
    };
    if previous
        .iter()
        .any(|(dest, source)| !valid_record(dest, source))
    {
        return Err("invalid link record".into());
    }
    let mut wanted = plan(base, root, files, report)?;
    let loader_update = plan_runtime(base, &previous, &mut wanted)?;
    let mut owned = Links::new();
    let mut parents = BTreeMap::new();
    // Check new destinations first so a previously removed directory can be
    // recreated even when an upgrade also removed other files in it.
    let stale = previous.keys().filter(|p| !wanted.contains_key(*p));
    for dest in wanted.keys().chain(stale) {
        let parent = dest.parent().ok_or("invalid link record")?;
        if !parents.contains_key(parent) {
            parents.insert(parent, directory(base, parent, wanted.contains_key(dest))?);
        }
        if !parents[parent] {
            if wanted.contains_key(dest) {
                report.skip(&base.join(dest), "unsafe or missing destination directory");
            }
            continue;
        }
        let link = base.join(dest);
        if let Some(old) = previous.get(dest) {
            if link
                .read_link()
                .is_ok_and(|target| target == root.join(old))
            {
                if wanted.get(dest) == Some(old) {
                    owned.insert(dest.clone(), old.clone());
                    report.kept += 1;
                    continue;
                }
                fs::remove_file(&link)?;
                report.removed += 1;
            }
        }
        if let Some(source) = wanted.get(dest) {
            match symlink(root.join(source), &link) {
                Ok(()) => {
                    owned.insert(dest.clone(), source.clone());
                    report.created += 1;
                }
                // Versions through 0.2.5 managed these launchers outside
                // the manifest. Import only the exact old launcher target.
                Err(e)
                    if e.kind() == ErrorKind::AlreadyExists
                        && parent == local_bin()
                        && source == Path::new(LAUNCHER)
                        && link
                            .read_link()
                            .is_ok_and(|target| target == Path::new(LAUNCHER)) =>
                {
                    owned.insert(dest.clone(), source.clone());
                    report.kept += 1;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    report.skip(&link, "preserving an existing file or link");
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    if owned != previous {
        let temp = state.with_extension(format!("tmp-{}", std::process::id()));
        let mut file = File::create_new(&temp)?;
        file.write_all(&serde_json::to_vec(&owned)?)?;
        fs::rename(temp, state)?;
    }
    check_runtime(base, &wanted, &owned)?;
    if let Some(contents) = loader_update {
        let config = base.join(MUSL_PATH);
        let temp = config.with_extension(format!("npkg-{}", std::process::id()));
        let mut file = File::create_new(&temp)?;
        file.write_all(contents.as_bytes())?;
        file.set_permissions(config.metadata()?.permissions())?;
        fs::rename(temp, config)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn limits_exports_to_supported_paths() {
        for path in [
            "/usr/include/a.h",
            "usr/include/../bin/x",
            "usr/lib/libc.so",
            "lib/libc.musl-x86_64.so.1",
            "lib/ld-musl-x86_64.so.1",
            "usr/lib/crt1.o",
            "usr/lib/npkg/libapk.so.3",
            "usr/share/npkg/keys/fake.pub",
            "usr/local/bin/app",
            "usr/share/../bin/app",
            "usr/share/zsh/../other/plugin",
            "usr/libexec/../../etc/profile",
            "usr/libexec/.hidden",
            "usr/lib64/sub/plugin.so",
            "var/cache/app/data",
            "etc/zsh/zshrc",
            "usr/bin/app",
        ] {
            assert_eq!(export_path(Path::new(path)), None, "{path}");
        }
        for path in [
            "usr/include/linux/version.h",
            "usr/lib/libstdc++.so.6",
            "usr/lib/libfoo-1.0.so",
            "usr/lib/libfoo.a",
            "usr/lib/pkgconfig/foo.pc",
            "usr/share/pkgconfig/foo.pc",
            "usr/lib/cmake/Foo/FooConfig.cmake",
            "usr/lib/zsh/5.9/zsh/zle.so",
            "usr/lib/zsh/5.10/zsh/net/socket.so",
            "usr/share/zsh/functions/Completion/compinit",
            "usr/share/zsh/site-functions/_example",
            "usr/share/icu/76.1/icudt76l.dat",
            "usr/share/icu/78.2.1/icudt78l.dat",
            "usr/share/terminfo/x/xterm",
            "usr/share/unknown/version/data.bin",
            "usr/lib/app/plugin.so",
            "usr/lib/node_modules/npm/bin/npm-cli.js",
            "usr/lib/python3.13/site-packages/app/__init__.py",
            "usr/libexec/git-core/git-http-fetch",
        ] {
            assert_eq!(export_path(Path::new(path)), Some(Path::new(&path[4..])));
        }
        assert_eq!(
            export_path(Path::new("lib/libfoo.so.1")),
            Some(Path::new("lib/libfoo.so.1"))
        );
    }

    #[test]
    fn command_aliases_migrate_and_preserve_system_commands() -> Result {
        let base = std::env::temp_dir()
            .canonicalize()?
            .join(format!("npkg-bin-{}", std::process::id()));
        fs::create_dir(&base)?;
        let root = base.join("usr/local/npkg/root");
        for dir in [
            root.join("usr/bin"),
            root.join("usr/libexec/tools"),
            base.join("bin"),
            base.join(local_bin()),
        ] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)?;
        }
        let files = [
            "usr/bin/probe",
            "usr/bin/sh",
            "usr/bin/npkg",
            "usr/bin/unsafe",
            "usr/bin/redirect",
            "usr/bin/privileged",
            "usr/bin/data",
            "usr/bin/manual",
            "usr/libexec/tools/app",
        ];
        for path in &files[1..] {
            let file = root.join(path);
            fs::write(&file, "binary")?;
            let mode = match *path {
                "usr/bin/unsafe" => 0o777,
                "usr/bin/privileged" => 0o4755,
                "usr/bin/data" => 0o644,
                _ => 0o755,
            };
            fs::set_permissions(&file, fs::Permissions::from_mode(mode))?;
        }
        symlink("../libexec/tools/app", root.join(files[0]))?;
        let system = base.join("bin/sh");
        fs::write(&system, "system")?;
        fs::remove_file(root.join("usr/bin/redirect"))?;
        symlink(&system, root.join("usr/bin/redirect"))?;
        let local = base.join("usr/local/bin/probe");
        symlink(LAUNCHER, &local)?;
        let manual = base.join("usr/local/bin/manual");
        symlink(&system, &manual)?;
        let alias = base.join(files[0]);
        let sync = || -> Result<Report> {
            let mut report = Report::default();
            refresh(
                &base,
                &root,
                files.into_iter().map(str::to_owned),
                &mut report,
            )?;
            Ok(report)
        };
        let first = sync()?;
        assert_eq!((first.created, first.kept), (2, 1));
        assert!(!base.join("usr/bin/manual").is_symlink());
        assert_eq!(alias.read_link()?, Path::new(LAUNCHER));
        assert_eq!(local.read_link()?, Path::new(LAUNCHER));
        assert_eq!(
            fs::read_to_string(base.join("usr/libexec/tools/app"))?,
            "binary"
        );
        for path in &files[1..7] {
            assert!(!base.join(path).is_symlink(), "{path}");
            assert!(!base
                .join(local_bin())
                .join(Path::new(path).file_name().unwrap())
                .is_symlink());
        }
        assert_eq!(sync()?.created, 0);
        fs::remove_file(&alias)?;
        fs::remove_file(&local)?;
        assert_eq!(sync()?.created, 2);
        fs::remove_file(&alias)?;
        symlink(&system, &alias)?;
        refresh(&base, &root, std::iter::empty(), &mut Report::default())?;
        assert_eq!(alias.read_link()?, system);
        assert_eq!(manual.read_link()?, system);
        assert_eq!(fs::read_to_string(&system)?, "system");
        assert!(!local.is_symlink());
        assert!(!base.join("usr/bin/manual").is_symlink());
        assert!(!base.join("usr/libexec/tools/app").is_symlink());
        fs::remove_dir_all(base)?;
        Ok(())
    }

    #[test]
    fn gcc95_shadowed_cxx_libraries_are_repaired_and_reversible() -> Result {
        let base = std::env::temp_dir()
            .canonicalize()?
            .join(format!("npkg-cxx-{}", std::process::id()));
        fs::create_dir(&base)?;
        let root = base.join("usr/local/npkg/root");
        let gcc = base.join("usr/local/gcc95/lib64");
        let runtime = base.join(CXX_DIR);
        let config = base.join(MUSL_PATH);
        for dir in [root.join("usr/lib"), gcc.clone(), base.join("etc")] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)?;
        }
        let write = |path: &Path, data: &str| -> io::Result<()> {
            fs::write(path, data)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        };
        let files = [
            "usr/lib/libstdc++.so.6",
            "usr/lib/libgcc_s.so.1",
            "usr/lib/libother.so.1",
        ];
        for src in files {
            write(&root.join(src), "apk")?;
        }
        let sync = || {
            refresh(
                &base,
                &root,
                files.into_iter().map(str::to_owned),
                &mut Report::default(),
            )
        };
        let old = gcc.join("libstdc++.so.6");
        let link = runtime.join("libstdc++.so.6");
        write(&old, "gcc95")?;
        sync()?;
        assert!(!config.exists() && !runtime.exists());
        let preferred = "/usr/lib:/usr/local/gcc95/lib64";
        write(&config, preferred)?;
        sync()?;
        assert_eq!(fs::read_to_string(&config)?, preferred);
        assert!(!runtime.exists());

        let path = "/usr/local/gcc95/lib64:/usr/local/gcc95/lib\n/usr/lib\n/lib\n";
        write(&config, path)?;
        sync()?;
        assert_eq!(link.read_link()?, root.join(files[0]));
        assert_eq!(
            runtime.join("libgcc_s.so.1").read_link()?,
            root.join(files[1])
        );
        assert!(!runtime.join("libother.so.1").exists());
        assert_eq!(fs::read_to_string(&old)?, "gcc95");
        fs::remove_file(&link)?;
        sync()?;
        assert_eq!(fs::read_to_string(&link)?, "apk");
        assert_eq!(fs::read_to_string(&config)?, format!("/{CXX_DIR}\n{path}"));
        refresh(&base, &root, std::iter::empty(), &mut Report::default())?;
        assert_eq!(fs::read_to_string(&config)?, path);
        assert_eq!(runtime.read_dir()?.count(), 0);

        // An unrelated file must not enter the loader's search path.
        write(&runtime.join("libother.so.1"), "local")?;
        assert!(sync().is_err());
        assert_eq!(fs::read_to_string(&config)?, path);
        fs::remove_file(runtime.join("libother.so.1"))?;
        fs::rename(&config, base.join("original"))?;
        symlink(base.join("original"), &config)?;
        assert!(sync().is_err());
        assert_eq!(fs::read_to_string(&config)?, path);
        fs::remove_dir_all(&base)?;
        Ok(())
    }

    #[test]
    fn refresh_repairs_missing_links_and_only_removes_its_own() -> Result {
        let base = std::env::temp_dir()
            .canonicalize()?
            .join(format!("npkg-links-{}", std::process::id()));
        fs::create_dir(&base)?;
        let root = base.join("usr/local/npkg/root");
        for dir in [
            GCC_USR,
            "usr/bin",
            "usr/include",
            "usr/local/npkg/root/usr/include/linux",
            "usr/local/npkg/root/usr/lib/pkgconfig",
            "usr/local/npkg/root/usr/lib/zsh/5.9/zsh",
            "usr/local/npkg/root/usr/share/zsh/functions/Completion",
            "usr/local/npkg/root/usr/share/icu/76.1",
            "usr/local/npkg/root/usr/include/redirect",
        ] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(base.join(dir))?;
        }
        let files = [
            "usr/include/linux/version.h",
            "usr/include/existing.h",
            "usr/include/local.h",
            "usr/include/out.h",
            "usr/include/redirect/bad.h",
            "usr/lib/libfoo.so.1",
            "usr/lib/libfoo.so",
            "usr/lib/pkgconfig/foo.pc",
            "usr/lib/zsh/5.9/zsh/zle.so",
            "usr/share/zsh/functions/Completion/compinit",
            "usr/share/icu/76.1/icudt76l.dat",
        ];
        for path in files {
            if path != "usr/include/out.h" && path != "usr/lib/libfoo.so" {
                fs::write(root.join(path), "package")?;
                fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o644))?;
            }
        }
        fs::write(base.join("usr/bin/tcc"), "")?;
        let existing = base.join("usr/include/existing.h");
        fs::write(&existing, "system")?;
        symlink(&existing, root.join("usr/include/out.h"))?;
        symlink(&base, base.join("usr/include/redirect"))?;
        symlink("libfoo.so.1", root.join("usr/lib/libfoo.so"))?;
        let manual = base.join("usr/include/local.h");
        symlink(root.join("usr/include/local.h"), &manual)?;
        let sync = || {
            refresh(
                &base,
                &root,
                files.into_iter().map(str::to_owned),
                &mut Report::default(),
            )
        };
        sync()?;
        let header = base.join("usr/include/linux/version.h");
        let lib = base.join("usr/lib/libfoo.so");
        let gcc = base.join(GCC_USR).join("lib/libfoo.so");
        let zle = base.join("usr/lib/zsh/5.9/zsh/zle.so");
        let compinit = base.join("usr/share/zsh/functions/Completion/compinit");
        let icu = base.join("usr/share/icu/76.1/icudt76l.dat");
        assert_eq!(
            icu.read_link()?,
            root.join("usr/share/icu/76.1/icudt76l.dat")
        );
        assert!(!base.join(GCC_USR).join("share/icu").exists());
        assert_eq!(zle.read_link()?, root.join("usr/lib/zsh/5.9/zsh/zle.so"));
        assert!(compinit.is_symlink());
        assert!(!base.join(GCC_USR).join("lib/zsh").exists());
        assert!(gcc.is_symlink() && header.is_symlink());
        assert_eq!(fs::read_to_string(&lib)?, "package");
        assert_eq!(base.join(MUSL_NAME).read_link()?, Path::new(LOADER));
        assert_eq!(fs::read_to_string(&existing)?, "system");
        assert!(!base.join("usr/include/out.h").is_symlink());
        assert!(!base.join("bad.h").is_symlink());
        fs::remove_file(&header)?;
        fs::remove_file(&icu)?;
        fs::remove_file(&lib)?;
        symlink(&existing, &lib)?;
        sync()?;
        assert!(header.is_symlink());
        assert_eq!(fs::read_to_string(&icu)?, "package");
        assert_eq!(lib.read_link()?, existing);
        fs::remove_dir_all(root.join("usr"))?;
        refresh(&base, &root, std::iter::empty(), &mut Report::default())?;
        assert!(!gcc.is_symlink() && !header.is_symlink());
        assert!(!zle.is_symlink() && !compinit.is_symlink());
        assert!(!icu.is_symlink());
        assert!(!base.join("usr/lib/pkgconfig/foo.pc").is_symlink());
        assert!(!base.join(MUSL_NAME).is_symlink());
        assert!(manual.is_symlink());
        assert_eq!(lib.read_link()?, existing);
        fs::remove_dir_all(&base)?;
        Ok(())
    }
}
