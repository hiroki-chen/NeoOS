//! Run the kernel APFS code with a host clock and a read-only disk image.
#![allow(dead_code, unused_imports, unused_variables)]
extern crate alloc;

#[macro_export]
macro_rules! kdebug {
    ($($arg:tt)*) => {};
}
#[macro_export]
macro_rules! kinfo {
    ($($arg:tt)*) => {};
}
#[macro_export]
macro_rules! kerror { ($($arg:tt)*) => { eprintln!($($arg)*) } }
#[macro_export]
macro_rules! function {
    () => {
        ""
    };
}

mod arch {
    pub const QWORD_LEN: usize = 8;
    pub const DWORD_LEN: usize = 4;
}
mod time {
    pub use std::time::{SystemTime, UNIX_EPOCH};

    pub fn realtime() -> Result<std::time::Duration, std::time::SystemTimeError> {
        SystemTime::now().duration_since(UNIX_EPOCH)
    }
}
mod fs {
    pub use crate::apfs;
}
#[path = "../../kernel/src/fs/apfs/mod.rs"]
pub mod apfs;
#[path = "../../kernel/src/drivers/block/cache.rs"]
mod cache;
#[path = "../../kernel/src/error.rs"]
mod error;
#[path = "../../kernel/src/drivers/isomorphic_drivers/block/pipeline.rs"]
mod pipeline;
#[path = "../../kernel/src/utils/checksum.rs"]
mod utils;
#[path = "../../kernel/src/vfs.rs"]
mod vfs;

#[cfg(unix)]
mod image {
    use super::apfs::{AppleFileSystem, Device};
    use super::error::{Errno, KResult};
    use crate::vfs::{Create, FileSystem, FileType, Inode};
    use std::{fs::File, os::unix::fs::FileExt, sync::Arc};

    struct Disk(File);
    impl Device for Disk {
        fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
            self.0.read_at(buf, offset as u64).map_err(|_| Errno::EIO)
        }
        fn write_buf_at(&self, _: usize, _: &[u8]) -> KResult<usize> {
            panic!("unexpected write to the base image")
        }
        fn sync(&self) -> KResult<()> {
            Ok(())
        }
    }

    fn mount() -> Arc<dyn Inode> {
        let path = std::env::var_os("NEOOS_APFS_IMAGE").expect("set NEOOS_APFS_IMAGE");
        let disk = Disk(File::open(path).unwrap());
        let apfs = AppleFileSystem::mount_container(Arc::new(disk)).unwrap();
        apfs.load_nx_object_map().unwrap();
        apfs.mount_volumns_all().unwrap();
        crate::mount::Tree::new()
            .mount_boot("/", "apfs", 0, apfs, None)
            .unwrap()
    }

    #[test]
    #[ignore = "requires an empty APFS image named untitled"]
    fn mount_and_reopen() {
        let root = mount();
        assert!(root.find(".").is_ok());
        if !cfg!(feature = "apfs_write") {
            assert!(matches!(
                root.create("test", Create::root(FileType::Dir, 0o755)),
                Err(Errno::EOPNOTSUPP)
            ));
            return;
        }
        let dir = root
            .create("test", Create::root(FileType::Dir, 0o755))
            .unwrap();
        let f = dir
            .create("file", Create::root(FileType::File, 0o600))
            .unwrap();
        let mut buf = [0xff; 13];
        assert_eq!(f.read_at(0, &mut buf), Ok(0));
        assert_eq!(f.write_at(4093, b"hello world"), Ok(11));
        assert_eq!(f.read_at(4091, &mut buf), Ok(13));
        assert_eq!(&buf, b"\0\0hello world");
        assert_eq!(f.metadata().unwrap().mode & 0o777, 0o600);
        assert_eq!(f.sync(), Err(Errno::EOPNOTSUPP));
        assert_eq!(f.sync(), Err(Errno::EOPNOTSUPP));
        drop(f);
        drop(dir);

        let reopened = root.lookup("test/file").unwrap();
        assert_eq!(reopened.metadata().unwrap().size, 4104);
        assert_eq!(reopened.read_at(4095, &mut buf), Ok(9));
        assert_eq!(&buf[..9], b"llo world");
        let second = root.lookup("test/file").unwrap();
        second.resize(4095).unwrap();
        second.resize(4110).unwrap();
        assert_eq!(reopened.read_at(4093, &mut buf), Ok(13));
        assert_eq!(&buf[..2], b"he");
        assert_eq!(&buf[2..], &[0; 11]);
        assert!(matches!(mount().find("test"), Err(Errno::ENOENT)));
    }

    // Mount an actual container read-only, appending a simulated reserved
    // region in memory. Reopen the volume after replay.
    #[cfg(feature = "apfs_write")]
    #[test]
    #[ignore = "requires an empty APFS image named untitled"]
    fn journal_across_mounts() {
        use std::sync::Mutex;
        struct JournalDisk {
            disk: Disk,
            end: usize,
            tail: Mutex<Vec<u8>>,
        }
        impl Device for JournalDisk {
            fn capacity(&self) -> Option<usize> {
                Some(self.end + 512 + super::apfs::JOURNAL_SIZE)
            }
            fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
                if offset < self.end {
                    return self.disk.read_buf_at(offset, buf);
                }
                let start = offset - self.end;
                buf.copy_from_slice(&self.tail.lock().unwrap()[start..start + buf.len()]);
                Ok(buf.len())
            }
            fn write_buf_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
                assert!(offset >= self.end + 512);
                let start = offset - self.end;
                self.tail.lock().unwrap()[start..start + buf.len()].copy_from_slice(buf);
                Ok(buf.len())
            }
            fn sync(&self) -> KResult<()> {
                Ok(())
            }
        }
        let path = std::env::var_os("NEOOS_APFS_IMAGE").unwrap();
        let disk = Arc::new(Disk(File::open(path).unwrap()));
        let info = AppleFileSystem::mount_container(disk.clone())
            .unwrap()
            .info();
        let end = info.blocks * info.bsize;
        let mut tail = vec![0; 64 * 1024];
        tail[..8].copy_from_slice(b"NEOLOG01");
        let disk = Arc::new(JournalDisk {
            disk: Arc::try_unwrap(disk).ok().unwrap(),
            end,
            tail: Mutex::new(tail),
        });
        let remount = || {
            let fs = AppleFileSystem::mount_container(disk.clone()).unwrap();
            fs.load_nx_object_map().unwrap();
            fs.mount_volumns_all().unwrap();
            fs.recover(end).unwrap();
            crate::mount::Tree::new()
                .mount_boot("/", "apfs", 0, fs, None)
                .unwrap()
        };
        {
            let root = remount();
            let dir = root
                .create("dir", Create::root(FileType::Dir, 0o755))
                .unwrap();
            let old = dir
                .create("file", Create::root(FileType::File, 0o644))
                .unwrap();
            old.write_at(0, b"old").unwrap();
            let temp = root
                .create("temp", Create::root(FileType::File, 0o600))
                .unwrap();
            temp.write_at(4095, b"hello").unwrap();
            temp.resize(4097).unwrap();
            root.rename("temp", &dir, "file").unwrap();
            // An open overwritten file is accessible until its last close.
            old.write_at(0, b"orphan").unwrap();
            let mut buf = [0; 6];
            assert_eq!(old.read_at(0, &mut buf), Ok(6));
            assert_eq!(&buf, b"orphan");
            root.link("copy", &temp).unwrap();
            dir.unlink("file").unwrap();
            root.unlink("dir").unwrap();
            temp.sync().unwrap();
        }
        let root = remount();
        let copy = root.find("copy").unwrap();
        assert_eq!(copy.metadata().unwrap().nlinks, 1);
        assert_eq!(copy.metadata().unwrap().mode & 0o777, 0o600);
        let mut buf = [0xff; 4];
        assert_eq!(copy.read_at(4094, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"\0he");
        for name in ["dir", "temp"] {
            assert!(matches!(root.find(name), Err(Errno::ENOENT)));
        }
        root.unlink("copy").unwrap();
        root.sync().unwrap();
        assert!(matches!(remount().find("copy"), Err(Errno::ENOENT)));
    }
}

#[cfg(all(unix, feature = "apfs_write"))]
mod checkpoint;

#[path = "../../kernel/src/fs/mount.rs"]
mod mount;
#[path = "../../kernel/src/fs/tmpfs.rs"]
mod tmpfs;
mod tmpfs_tests;
mod vfs_tests;

// What tmpfs and the mount tree need from the rest of the kernel.
#[path = "../../kernel/src/sync/rcu.rs"]
mod rcu;
fn cpu_id() -> usize {
    thread_local!(static ID: usize = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    ID.with(|id| *id)
}
mod sync {
    pub use crate::rcu::RcuLock;
    pub use std::sync::{LazyLock, OnceLock};
}
mod memory {
    pub fn physical_memory_bytes() -> (usize, usize) {
        (1 << 30, 1 << 29)
    }
}
mod devfs {
    use crate::vfs::Inode;
    use std::sync::Arc;

    pub fn driver(_: usize) -> Option<Arc<dyn Inode>> {
        None
    }
}
mod mm {
    use std::{ops::Range, sync::Mutex};

    pub struct Frame(Mutex<Box<[u8; 4096]>>);

    impl Frame {
        pub fn filled(at: usize, data: &[u8]) -> Option<Self> {
            // Catch reads of bytes that nobody wrote.
            let frame = Self(Mutex::new(Box::new([0xaa; 4096])));
            frame.clear(0..at);
            frame.write(at, data);
            frame.clear(at + data.len()..4096);
            Some(frame)
        }
        pub fn read(&self, at: usize, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0.lock().unwrap()[at..at + buf.len()]);
        }
        pub fn write(&self, at: usize, data: &[u8]) {
            self.0.lock().unwrap()[at..at + data.len()].copy_from_slice(data);
        }
        pub fn clear(&self, range: Range<usize>) {
            self.0.lock().unwrap()[range].fill(0);
        }
    }
}

static INODE_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
