use super::{libraries, success, Manager, Package, Result, BINS, LOADER, SAFE};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, PartialEq)]
enum Binary {
    Static,
    Musl,
    Unknown,
}

// Read just the ELF64 header and PT_INTERP. Never execute the application
// or invoke an interpreter supplied by the package during a check.
fn inspect(file: &mut File) -> Result<Binary> {
    let mut header = [0u8; 64];
    match file.read_exact(&mut header[..4]) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Binary::Unknown),
        other => other?,
    }
    if !header.starts_with(b"\x7fELF") {
        return Ok(Binary::Unknown);
    }
    file.read_exact(&mut header[4..])?;
    if header[4..7] != [2, 1, 1] || header[18..20] != [62, 0] {
        return Err("requires a little-endian x86_64 ELF".into());
    }
    let word = |bytes: &[u8]| u16::from_le_bytes(bytes.try_into().unwrap());
    let long = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
    let offset = long(&header[32..40]);
    let count = u64::from(word(&header[56..58]));
    if !matches!(word(&header[16..18]), 2 | 3)
        || word(&header[54..56]) != 56
        || !(1..=1024).contains(&count)
        || offset > file.metadata()?.len().saturating_sub(count * 56)
    {
        return Err("invalid ELF program header table".into());
    }
    let mut ph = [0u8; 56];
    for i in 0..count {
        file.read_exact_at(&mut ph, offset + i * 56)?;
        if ph[..4] == 3u32.to_le_bytes() {
            let mut interp = [0u8; LOADER.len() + 1];
            if long(&ph[32..40]) != interp.len() as u64 {
                return Err("unsupported ELF interpreter".into());
            }
            file.read_exact_at(&mut interp, long(&ph[8..16]))?;
            if interp[..LOADER.len()] != *LOADER.as_bytes() || interp[LOADER.len()] != 0 {
                return Err("unsupported ELF interpreter".into());
            }
            return Ok(Binary::Musl);
        }
    }
    Ok(Binary::Static)
}

impl Manager {
    fn inspect_command(&self, rel: &str) -> Result<Binary> {
        let path = self.root.join(rel);
        if !path.canonicalize()?.starts_with(&self.root) {
            return Err("outside the package root".into());
        }
        use std::os::unix::fs::MetadataExt;
        let metadata = path.metadata()?;
        if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
            return Err("not an executable file".into());
        }
        let kind = inspect(&mut File::open(&path)?)?;
        if kind == Binary::Musl {
            let status = Command::new(LOADER)
                .arg("--list")
                .arg(&path)
                .env_remove("LD_PRELOAD")
                .env("LD_LIBRARY_PATH", libraries(&self.root)?)
                .stdout(Stdio::null())
                .status()?;
            if !status.success() {
                return Err("dynamic loading failed".into());
            }
        }
        Ok(kind)
    }

    pub(super) fn check_package(&self, package: &Package, all: &[Package]) -> Result {
        println!("Host x86_64, musl. Simulating installation (no packages will be changed).");
        for p in all {
            if !matches!(p.arch.as_str(), "x86_64" | "noarch") {
                return Err(format!("{} has incompatible architecture {}", p.name, p.arch).into());
            }
            if matches!(
                p.name.as_str(),
                "linux-lts" | "linux-virt" | "linux-firmware" | "openrc"
            ) || p.name.ends_with("-openrc")
            {
                return Err(
                    format!("{} requires Linux firmware, a kernel or OpenRC", p.name).into(),
                );
            }
        }
        success(
            self.repo()
                .arg("add")
                .args(SAFE)
                .args(["--simulate", "--", &package.name]),
        )?;
        if !package.status.iter().any(|s| s == "installed") {
            println!("Install plan OK. Runtime unknown until installed and tested on NeoOS.");
            return Ok(());
        }
        let mut failed = false;
        for rel in self.installed_files(&package.name)? {
            if !Path::new(&rel)
                .parent()
                .is_some_and(|dir| BINS.iter().any(|bin| dir == Path::new(bin)))
            {
                continue;
            }
            match self.inspect_command(&rel) {
                Ok(Binary::Musl) => println!("OK    {rel} shared libraries resolved"),
                Ok(Binary::Static) => println!("OK    {rel} static ELF"),
                Ok(Binary::Unknown) => println!("UNKNOWN  {rel} script or unrecognized executable"),
                Err(e) => {
                    eprintln!("FAIL  {rel} {e}");
                    failed = true;
                }
            }
        }
        if failed {
            return Err("installed command checks failed".into());
        }
        println!("Runtime unverified. Loader checks do not test kernel syscalls or services.");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    fn inspect_bytes(bytes: &[u8]) -> Result<Binary> {
        let path = std::env::temp_dir().join(format!("npkg-elf-{}", std::process::id()));
        let mut file = File::create_new(&path)?;
        fs::remove_file(path)?;
        file.write_all(bytes)?;
        use std::io::Seek;
        file.rewind()?;
        inspect(&mut file)
    }

    #[test]
    fn checks_machine_interpreter_and_truncation_without_execution() {
        assert_eq!(inspect_bytes(b"#!/bin/sh\n").unwrap(), Binary::Unknown);
        let mut elf = vec![0; 64 + 56];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 3;
        elf[18] = 62;
        elf[32] = 64;
        elf[54] = 56;
        elf[56] = 1;
        elf[64] = 1;
        assert_eq!(inspect_bytes(&elf).unwrap(), Binary::Static);
        elf[64] = 3;
        elf[72] = 120;
        elf[96] = (LOADER.len() + 1) as u8;
        assert!(inspect_bytes(&elf).is_err());
        elf.extend_from_slice(LOADER.as_bytes());
        elf.push(0);
        assert_eq!(inspect_bytes(&elf).unwrap(), Binary::Musl);
        elf[121] = b'X';
        assert!(inspect_bytes(&elf).is_err());
        elf[121] = b'l';
        elf[18] = 183;
        assert!(inspect_bytes(&elf).is_err());
    }
}
