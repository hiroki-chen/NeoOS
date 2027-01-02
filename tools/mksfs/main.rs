//! Build a bootable SFS volume from an init executable or a staged root.
extern crate alloc;

use error::{Errno, KResult};
use std::{env, fs, os::unix::fs::FileExt, path::Path, sync::Arc};
use vfs::{Create, FileSystem, FileType, Inode};

#[allow(dead_code)]
#[path = "../../kernel/src/error.rs"]
mod error;
#[allow(dead_code)]
#[path = "../../kernel/src/fs/sfs/mod.rs"]
mod sfs;
#[allow(dead_code)]
#[path = "../../kernel/src/vfs.rs"]
mod vfs;

impl sfs::Device for fs::File {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        self.read_exact_at(buf, offset as u64)
            .map_err(|_| Errno::EIO)?;
        Ok(buf.len())
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        self.write_all_at(buf, offset as u64)
            .map_err(|_| Errno::EIO)?;
        Ok(buf.len())
    }

    fn sync(&self) -> KResult<()> {
        self.sync_all().map_err(|_| Errno::EIO)
    }
}

fn write(dir: &dyn Inode, name: &str, mode: u16, data: &[u8]) {
    let file = dir
        .create(name, Create::root(FileType::File, mode))
        .expect("create file");
    assert_eq!(file.write_at(0, data).unwrap(), data.len());
}

fn populate(dir: &dyn Inode, source: &Path) {
    for entry in fs::read_dir(source).expect("read staged root") {
        let entry = entry.expect("directory entry");
        let name = entry.file_name();
        let name = name.to_str().expect("UTF-8 file name");
        let ty = entry.file_type().expect("file type");
        // Untagged SFS images give the staged tree mode 0755.
        if ty.is_dir() {
            let child = dir
                .create(name, Create::root(FileType::Dir, 0o755))
                .expect("mkdir");
            populate(&*child, &entry.path());
        } else if ty.is_symlink() {
            let target = fs::read_link(entry.path()).expect("read link");
            let mut attrs = Create::symlink(target.to_str().expect("UTF-8 target"), 0, 0);
            attrs.mode = 0o755;
            dir.create(name, attrs).expect("symlink");
        } else if ty.is_file() {
            write(
                dir,
                name,
                0o755,
                &fs::read(entry.path()).expect("read staged file"),
            );
        } else {
            panic!("unsupported staged file {name}");
        }
    }
}

fn main() {
    let mut args = env::args_os().skip(1);
    let path = args.next().expect("expected output path");
    let source = args.next().expect("expected init ELF or root directory");
    let source = Path::new(&source);
    let bytes = if source.is_dir() {
        16usize << 30
    } else {
        10usize << 30
    };
    let file = fs::File::create_new(path).expect("create new disk");
    file.set_len(bytes as u64).expect("size disk");
    let fs = sfs::SimpleFileSystem::create(Arc::new(file), bytes).expect("create SFS");
    let root = fs.root_inode();
    if source.is_dir() {
        populate(&*root, source);
    } else {
        write(&*root, "init", 0o755, &fs::read(source).expect("read init"));
        write(&*root, "motd", 0o644, b"Welcome to NeoOS on AArch64!\n");
    }
    fs.sync().expect("sync SFS");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use vfs::{Change, Patch, Timestamp};

    struct Disk(Mutex<Vec<u8>>);
    impl sfs::Device for Disk {
        fn read_at(&self, at: usize, bytes: &mut [u8]) -> KResult<usize> {
            bytes.copy_from_slice(&self.0.lock().unwrap()[at..at + bytes.len()]);
            Ok(bytes.len())
        }
        fn write_at(&self, at: usize, bytes: &[u8]) -> KResult<usize> {
            self.0.lock().unwrap()[at..at + bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }
        fn sync(&self) -> KResult<()> {
            Ok(())
        }
    }

    #[test]
    fn directory_attributes_and_links_survive_reopen() {
        const SIZE: usize = 1024 * 1024;
        let disk = Arc::new(Disk(Mutex::new(vec![0; SIZE])));
        let bytes = vec![37; 8193];
        let now = Timestamp { sec: 101, nsec: 7 };
        {
            let fs = sfs::SimpleFileSystem::create(disk.clone(), SIZE).unwrap();
            let root = fs.root_inode();
            let dir = root
                .create(
                    "dir",
                    Create {
                        uid: 77,
                        gid: 99,
                        ..Create::root(FileType::Dir, 0o2750)
                    },
                )
                .unwrap();
            write(&*dir, "file", 0o6755, &bytes);
            let file = dir.find("file").unwrap();
            file.update(Change::Checked(&|cur| {
                Ok(Patch::chown(cur, Some(100), Some(123), now))
            }))
            .unwrap();
            file.update(Change::Modified(Timestamp { sec: 22, nsec: 0 }))
                .unwrap();
            dir.create("link", Create::symlink("file", 100, 123))
                .unwrap();
            fs.sync().unwrap();
        }
        let fs = sfs::SimpleFileSystem::open(disk).unwrap();
        let dir = fs.root_inode().find("dir").unwrap();
        let meta = dir.metadata().unwrap();
        assert_eq!((meta.uid, meta.gid, meta.mode), (77, 99, 0o2750));
        let entries = dir.list().unwrap();
        assert!(entries
            .iter()
            .any(|e| e.name == "link" && e.kind == FileType::SymLink));
        assert_eq!(
            dir.find("link").unwrap().read_link().unwrap().text(),
            "file"
        );
        let file = dir.find("file").unwrap();
        let meta = file.metadata().unwrap();
        assert_eq!((meta.uid, meta.gid, meta.mode), (100, 123, 0o755));
        assert_eq!(meta.ctime, now);
        assert_eq!(meta.mtime.sec, 22);
        let mut out = vec![0; bytes.len()];
        assert_eq!(file.read_at(0, &mut out), Ok(bytes.len()));
        assert_eq!(bytes, out);
    }
}
