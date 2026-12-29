//! End-to-end tests over an unmodified, freshly formatted mkapfs image.
//! All writes are redirected to a sector map. Remounting without recover()
//! ensures that the APFS catalog itself contains the committed data.
use super::apfs::{AppleFileSystem, Device, JOURNAL_SIZE};
use super::error::{Errno, KResult};
use rcore_fs::vfs::{FileSystem, FileType, FsError, INode};
use std::{
    collections::BTreeMap,
    fs::File,
    os::unix::fs::FileExt,
    sync::{Arc, Mutex},
};

const SECTOR: usize = 512;
const BLOCK: usize = 4096;

#[derive(Clone, Copy, Default, PartialEq)]
enum Fault {
    #[default]
    None,
    TearDescriptor,
    FailPublicationFlush,
    FailReset,
    NextFlush,
}

#[derive(Default)]
struct State {
    sectors: BTreeMap<usize, [u8; SECTOR]>,
    fault: Fault,
    publications: usize,
}

struct Disk {
    base: File,
    end: usize,
    state: Mutex<State>,
}

impl Disk {
    fn new() -> Arc<Self> {
        let path = std::env::var_os("NEOOS_APFS_IMAGE").expect("set NEOOS_APFS_IMAGE");
        let base = File::open(path).unwrap();
        let mut header = [0; SECTOR];
        base.read_exact_at(&mut header, 0).unwrap();
        let end = u64::from_le_bytes(header[40..48].try_into().unwrap()) as usize * BLOCK;
        let disk = Arc::new(Self {
            base,
            end,
            state: Mutex::default(),
        });
        let mut label = [0; SECTOR];
        label[..8].copy_from_slice(b"NEOLOG01");
        disk.state.lock().unwrap().sectors.insert(end, label);
        disk
    }

    fn mount(self: &Arc<Self>, replay: bool) -> Arc<AppleFileSystem> {
        let fs = AppleFileSystem::mount_container(self.clone()).unwrap();
        fs.load_nx_object_map().unwrap();
        fs.mount_volumns_all().unwrap();
        if replay {
            fs.recover(self.end).unwrap();
        }
        fs
    }

    fn header(&self, slot: usize) -> (u64, u64) {
        let mut data = [0; SECTOR];
        self.read_buf_at(self.end + (1 + slot) * SECTOR, &mut data)
            .unwrap();
        assert_eq!(&data[8..16], b"NEOCMT02");
        (
            u64::from_le_bytes(data[16..24].try_into().unwrap()),
            u64::from_le_bytes(data[24..32].try_into().unwrap()),
        )
    }

    fn store(&self, offset: usize, data: &[u8]) -> KResult<usize> {
        assert_eq!(offset % SECTOR, 0);
        assert_eq!(data.len() % SECTOR, 0);
        let mut state = self.state.lock().unwrap();
        for (i, chunk) in data.chunks_exact(SECTOR).enumerate() {
            state
                .sectors
                .insert(offset + i * SECTOR, chunk.try_into().unwrap());
        }
        Ok(data.len())
    }
}

impl Device for Disk {
    fn capacity(&self) -> Option<usize> {
        Some(self.end + SECTOR + JOURNAL_SIZE)
    }
    fn supports_checkpoints(&self) -> bool {
        true
    }
    fn read_buf_at(&self, offset: usize, data: &mut [u8]) -> KResult<usize> {
        let state = self.state.lock().unwrap();
        let mut done = 0;
        while done < data.len() {
            let pos = offset + done;
            let within = pos % SECTOR;
            let len = (SECTOR - within).min(data.len() - done);
            let dst = &mut data[done..done + len];
            if let Some(sector) = state.sectors.get(&(pos - within)) {
                dst.copy_from_slice(&sector[within..within + len]);
            } else if pos < self.end {
                self.base
                    .read_exact_at(dst, pos as u64)
                    .map_err(|_| Errno::EIO)?;
            } else {
                dst.fill(0);
            }
            done += len;
        }
        Ok(done)
    }
    fn write_checkpoint_at(&self, offset: usize, data: &[u8]) -> KResult<usize> {
        assert!(offset > 0 && offset % BLOCK == 0 && offset + BLOCK <= self.end);
        assert_eq!(data.len(), BLOCK);
        if offset <= 64 * BLOCK && &data[32..36] == b"NXSB" {
            let mut state = self.state.lock().unwrap();
            if state.fault == Fault::TearDescriptor {
                drop(state);
                // Withhold the first sector, including the checksum and XID.
                self.store(offset + SECTOR, &data[SECTOR..])?;
                return Ok(BLOCK - SECTOR);
            }
            if state.fault == Fault::FailPublicationFlush {
                state.fault = Fault::NextFlush;
            }
            state.publications += 1;
        }
        self.store(offset, data)
    }
    fn write_buf_at(&self, offset: usize, data: &[u8]) -> KResult<usize> {
        assert!(offset >= self.end + SECTOR && offset + data.len() <= self.capacity().unwrap());
        if self.state.lock().unwrap().fault == Fault::FailReset {
            return Err(Errno::EIO);
        }
        self.store(offset, data)
    }
    fn sync(&self) -> KResult<()> {
        if self.state.lock().unwrap().fault == Fault::NextFlush {
            return Err(Errno::EIO);
        }
        Ok(())
    }
}

fn contents(inode: &Arc<dyn INode>) -> Vec<u8> {
    let mut bytes = vec![0; inode.metadata().unwrap().size];
    assert_eq!(inode.read_at(0, &mut bytes), Ok(bytes.len()));
    bytes
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn native_mount_and_reclaim() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let dir = root.create("dir", FileType::Dir, 0o755).unwrap();
    let file = dir.create("source", FileType::File, 0o640).unwrap();
    file.write_at(BLOCK - 1, b"abc").unwrap();
    root.link("copy", &file).unwrap();
    root.sync_all().unwrap();
    assert_eq!(disk.header(0), (1024, 2));
    assert_eq!(disk.header(1), (1024, 2));
    let image = disk.mount(false);
    assert!(image.has_native_checkpoint());
    let from_apfs = image.root_inode().lookup("dir/source").unwrap();
    assert_eq!(&contents(&from_apfs)[BLOCK - 2..], b"\0abc");
    assert_eq!(from_apfs.metadata().unwrap().nlinks, 2);
    // Keep an old fd live while reusing its former journal sectors.
    let other = root.create("other", FileType::File, 0o644).unwrap();
    other.write_at(0, &[77; BLOCK * 2]).unwrap();
    assert_eq!(&contents(&file)[BLOCK - 2..], b"\0abc");
    dir.unlink("source").unwrap();
    file.resize(BLOCK).unwrap();
    file.sync_all().unwrap();
    root.sync_all().unwrap();
    assert_eq!(disk.header(0), (1024, 3));
    assert_eq!(disk.state.lock().unwrap().publications, 2);
    let root = disk.mount(true).root_inode();
    let copy = root.find("copy").unwrap();
    assert_eq!(copy.metadata().unwrap().nlinks, 1);
    assert_eq!(contents(&copy)[BLOCK - 1], b'a');
    assert!(matches!(
        root.lookup("dir/source"),
        Err(FsError::EntryNotFound)
    ));
    assert_eq!(contents(&root.find("other").unwrap()), vec![77; BLOCK * 2]);
    copy.write_at(0, b"updated").unwrap();
    let root = disk.mount(true).root_inode();
    assert_eq!(&contents(&root.find("copy").unwrap())[..7], b"updated");
    root.sync_all().unwrap();
    assert_eq!(disk.header(0), (1024, 4));
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn crash_at_checkpoint_publication() {
    for fault in [
        Fault::TearDescriptor,
        Fault::FailPublicationFlush,
        Fault::FailReset,
    ] {
        let disk = Disk::new();
        {
            let root = disk.mount(true).root_inode();
            let file = root.create("first", FileType::File, 0o600).unwrap();
            file.write_at(0, b"before").unwrap();
            file.sync_all().unwrap();
            file.write_at(0, b"after!").unwrap();
            root.create("second", FileType::Dir, 0o755).unwrap();
            disk.state.lock().unwrap().fault = fault;
            assert_eq!(root.sync_all(), Err(FsError::DeviceError));
            assert_eq!(file.write_at(0, b"later"), Err(FsError::DeviceError));
        }
        disk.state.lock().unwrap().fault = Fault::None;
        let native = disk.mount(false).root_inode();
        let expected = if fault == Fault::TearDescriptor {
            b"before"
        } else {
            b"after!"
        };
        assert_eq!(contents(&native.find("first").unwrap()), expected);
        let root = disk.mount(true).root_inode();
        assert!(root.find("second").is_ok());
        assert_eq!(contents(&root.find("first").unwrap()), b"after!");
        root.create("third", FileType::Dir, 0o755).unwrap();
        root.sync_all().unwrap();
        assert!(disk.mount(false).root_inode().find("third").is_ok());
    }
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn unlinked_handles_delay_reuse_until_close() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let dir = root.create("removed", FileType::Dir, 0o755).unwrap();
    let fd = dir.create("tmp", FileType::File, 0o600).unwrap();
    fd.write_at(0, b"before").unwrap();
    root.sync_all().unwrap();
    fd.write_at(2, b"ZZ").unwrap();
    dir.unlink("tmp").unwrap();
    root.unlink("removed").unwrap();
    assert!(matches!(
        dir.create("late", FileType::File, 0o600),
        Err(FsError::EntryNotFound)
    ));
    root.sync_all().unwrap();
    assert_eq!(disk.state.lock().unwrap().publications, 1);
    assert_eq!(contents(&fd), b"beZZre");
    assert!(matches!(
        disk.mount(true).root_inode().find("removed"),
        Err(FsError::EntryNotFound)
    ));
    drop(fd);
    root.sync_all().unwrap();
    assert_eq!(disk.header(0), (1024, 3));
    assert!(matches!(
        disk.mount(false).root_inode().find("removed"),
        Err(FsError::EntryNotFound)
    ));
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn oversize_live_set_keeps_the_log_and_retries_after_shrink() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let file = root.create("sparse", FileType::File, 0o600).unwrap();
    file.write_at(0, b"head").unwrap();
    file.resize(disk.end).unwrap();
    root.sync_all().unwrap();
    assert_eq!(disk.state.lock().unwrap().publications, 0);
    let root = disk.mount(true).root_inode();
    let file = root.find("sparse").unwrap();
    assert_eq!(file.metadata().unwrap().size, disk.end);
    file.resize(4).unwrap();
    root.sync_all().unwrap();
    assert_eq!(disk.header(1), (1024, 2));
    let root = disk.mount(false).root_inode();
    assert_eq!(contents(&root.find("sparse").unwrap()), b"head");
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn concurrent_writes_and_sync_survive_remount() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|threads| {
        for i in 0..4 {
            let root = root.clone();
            let barrier = &barrier;
            threads.spawn(move || {
                let file = root
                    .create(&format!("file{i}"), FileType::File, 0o600)
                    .unwrap();
                barrier.wait();
                for step in 0..8 {
                    file.write_at(step, &[i + step as u8]).unwrap();
                    if step % 2 == 0 {
                        file.sync_data().unwrap();
                    }
                }
            });
        }
    });
    let root = disk.mount(true).root_inode();
    root.sync_all().unwrap();
    let root = disk.mount(false).root_inode();
    for i in 0..4 {
        let file = root.find(&format!("file{i}")).unwrap();
        assert_eq!(contents(&file), (i..i + 8).collect::<Vec<u8>>());
    }
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn space_accounts_for_pending_writes_and_the_reserved_bank() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let before = fs.info();
    assert_eq!(before.blocks * before.bsize, disk.end);
    assert!(before.bavail > 0 && before.bavail < before.bfree);
    assert!(before.bfree < before.blocks);
    let file = root.create("data", FileType::File, 0o600).unwrap();
    file.write_at(BLOCK, b"x").unwrap();
    root.link("alias", &file).unwrap();
    assert_eq!(fs.info().bavail, before.bavail - 2);
    assert_eq!(fs.info().bfree, before.bfree - 2);
    root.sync_all().unwrap();
    let committed = fs.info();
    let remount = disk.mount(true);
    assert_eq!(remount.info().bavail, committed.bavail);
    assert_eq!(remount.info().bfree, committed.bfree);
    let root = remount.root_inode();
    let handle = root.find("data").unwrap();
    handle.resize(1).unwrap();
    assert_eq!(remount.info().bavail, committed.bavail + 1);
    root.unlink("alias").unwrap();
    root.unlink("data").unwrap();
    assert_eq!(remount.info().bavail, committed.bavail + 1);
    drop(handle);
    assert_eq!(remount.info().bavail, committed.bavail + 2);
}
