//! The firmware of the N1 wireless chip. It belongs to Apple, so everybody has
//! to fetch it from there. It must not get into the repository or a release.
use super::alpine::{check_sums, curl};
use super::{Options, Result};
use std::fs;
use std::process::Command;

/// The system image of macOS 27.3.1. The installed version does not matter,
/// but this one has the interface that the Linux driver was tested with.
const PACKAGE: &str = "https://updates.cdn-apple.com/2026FallFCS/b4fd2908-58c9-4027-b19b-0a631089ba22/UniversalMac_27.3.1_26C91_Restore.ipsw";

/// A compressed file in the package, which is a ZIP archive of 26 GB.
struct Part {
    name: &'static str,
    start: u64,
    packed: u64,
    checksum: u32,
    size: u32,
}

/// Firmware/t2026macG1/Release/ftab.bin
const TABLE: Part = Part {
    name: "ftab.bin",
    start: 25_246_813_300,
    packed: 12_566_005,
    checksum: 0xb099_5b0f,
    size: 31_131_284,
};
/// Firmware/Manifests/restore/macOS Customer/centauri/centauri.j716sap.im4m,
/// the signature for the 16-inch MacBook Pro with M5 Pro. It is the same for
/// all of them.
const MANIFEST: Part = Part {
    name: "centauri.j716sap.im4m",
    start: 24_070_095_682,
    packed: 4267,
    checksum: 0xaa58_14ab,
    size: 7771,
};

pub const NAME: &str = "j716s-ftab.bin";
/// Of the two files together.
const SHA256: &str = "0cbd40a7635b89e2cad1351e0d5dbeb54bc1de589cd5fce151e6e54148a76a0e";

/// Make a file for gzip, which also verifies the checksum and the size.
fn gzip(part: &Part, packed: &[u8]) -> Vec<u8> {
    let header = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let end = [part.checksum.to_le_bytes(), part.size.to_le_bytes()];
    [&header[..], packed, end.as_flattened()].concat()
}

/// Append the manifest and note its place in the header. The chip does not
/// accept the table without it.
fn join(mut table: Vec<u8>, manifest: &[u8]) -> Vec<u8> {
    for (offset, value) in [(0x10, table.len()), (0x14, manifest.len())] {
        table[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
    }
    table.extend(manifest);
    table
}

impl Options {
    /// Create WORK_DIR/apple/firmware/j716s-ftab.bin for the next build.
    pub fn fetch_firmware(&self) -> Result {
        let dir = self.work.join("firmware");
        self.mkdir(&dir)?;
        let (table, manifest) = (self.part(&TABLE)?, self.part(&MANIFEST)?);
        let new = format!("{NAME}.new");
        if !self.dry {
            fs::write(dir.join(&new), join(table, &manifest))?;
            fs::write(dir.join("SHA256SUMS"), format!("{SHA256}  {new}\n"))?;
        }
        self.run(check_sums().current_dir(&dir).arg("SHA256SUMS"))?;
        if !self.dry {
            fs::rename(dir.join(new), dir.join(NAME))?;
        }
        println!("The next build for --platform apple includes this firmware.");
        Ok(())
    }

    fn part(&self, part: &Part) -> Result<Vec<u8>> {
        let file = self.work.join("firmware").join(part.name);
        let packed = part.packed.to_string();
        // Refuse the whole package, in case a server ignores the range.
        self.run(
            curl()
                .args(["--max-filesize", &packed, "--range"])
                .arg(format!("{}-{}", part.start, part.start + part.packed - 1))
                .arg("--output")
                .arg(&file)
                .arg(PACKAGE),
        )?;
        let mut unpack = Command::new("gzip");
        unpack.arg("-dc").arg(&file);
        eprintln!("+ {unpack:?}");
        if self.dry {
            return Ok(Vec::new());
        }
        fs::write(&file, gzip(part, &fs::read(&file)?))?;
        let result = unpack.output()?;
        fs::remove_file(&file)?;
        if !result.status.success() {
            let text = String::from_utf8_lossy(&result.stderr);
            return Err(format!("cannot unpack {}: {text}", part.name).into());
        }
        Ok(result.stdout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_follows_the_table() {
        let file = join(vec![7; 0x30], b"manifest");
        assert_eq!(file[0x10..0x18], [0x30, 0, 0, 0, 8, 0, 0, 0]);
        assert_eq!((file[0xf], file[0x18]), (7, 7));
        assert!(file.ends_with(b"\x07manifest"));
    }

    #[test]
    fn gzip_accepts_the_parts_of_an_archive() {
        // "NeoOS" in one block without compression, as in a ZIP archive.
        let packed = b"\x01\x05\0\xfa\xffNeoOS";
        let mut part = Part {
            name: "test",
            checksum: 0xeb11_c99d,
            size: 5,
            ..MANIFEST
        };
        let file = std::env::temp_dir().join(format!("neoos-xtask-{}", std::process::id()));
        let unpack = |part: &Part| {
            fs::write(&file, gzip(part, packed)).unwrap();
            let result = Command::new("gzip").arg("-dc").arg(&file).output();
            fs::remove_file(&file).unwrap();
            result.unwrap()
        };
        let result = unpack(&part);
        assert!(result.status.success() && result.stdout == b"NeoOS");
        part.checksum += 1;
        assert!(!unpack(&part).status.success());
    }
}
