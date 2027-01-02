//! End-to-end tests over an unmodified, freshly formatted mkapfs image.
//! All writes are redirected to a sector map. Remounting without recover()
//! ensures that the APFS catalog itself contains the committed data.
use super::apfs::{AppleFileSystem, Device, JOURNAL_SIZE};
use super::error::{Errno, KResult};
use crate::vfs::{Change, Create, FileSystem, FileType, Inode, Patch};
use std::{
    collections::BTreeMap,
    fs::File,
    os::unix::fs::FileExt,
    sync::{Arc, Mutex},
};

const SECTOR: usize = 512;
const BLOCK: usize = 4096;
const CHUNK: usize = 64 * 1024;
const MIB: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Io {
    Log(usize, usize),
    Commit,
    Flush,
    Data(usize, usize),
    Metadata,
    Publish,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Fault {
    #[default]
    None,
    ShortStage,
    ShortRead,
    TearDescriptor,
    FailPublicationFlush,
    FailReset,
    NextFlush,
    ShortLog,
    MissingCommit,
    NoSpace,
    SecondData,
    Metadata,
}

#[derive(Default)]
struct State {
    sectors: BTreeMap<usize, [u8; SECTOR]>,
    fault: Fault,
    publications: usize,
    journal_writes: usize,
    checkpoint_sizes: Vec<usize>,
    checkpoint_reads: Vec<usize>,
    flushes: usize,
    io: Vec<Io>,
}

struct Disk {
    base: File,
    end: usize,
    data_start: usize,
    transfer_size: usize,
    state: Mutex<State>,
    on_stage: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Disk {
    fn new() -> Arc<Self> {
        Self::with_transfer_size(64 * 1024)
    }

    fn with_transfer_size(transfer_size: usize) -> Arc<Self> {
        let path = std::env::var_os("NEOOS_APFS_IMAGE").expect("set NEOOS_APFS_IMAGE");
        let base = File::open(path).unwrap();
        let mut header = [0; SECTOR];
        base.read_exact_at(&mut header, 0).unwrap();
        let end = u64::from_le_bytes(header[40..48].try_into().unwrap()) as usize * BLOCK;
        // The mkapfs image starts with the spaceman in data ring slot 3.
        // Classify transfers independently using its internal pool bounds.
        base.read_exact_at(&mut header, 68 * BLOCK as u64).unwrap();
        let word = |p| u64::from_le_bytes(header[p..p + 8].try_into().unwrap()) as usize;
        let disk = Arc::new(Self {
            base,
            end,
            data_start: (word(176) + word(152)) * BLOCK,
            transfer_size,
            state: Mutex::default(),
            on_stage: Mutex::default(),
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
    fn checkpoint_transfer_size(&self) -> usize {
        self.transfer_size
    }
    fn read_checkpoint_at(&self, offset: usize, data: &mut [u8]) -> KResult<usize> {
        assert!(offset % BLOCK == 0 && offset + data.len() <= self.capacity().unwrap());
        assert!(data.len() % BLOCK == 0 && (BLOCK..=self.transfer_size).contains(&data.len()));
        self.state.lock().unwrap().checkpoint_reads.push(data.len());
        if self.state.lock().unwrap().fault == Fault::ShortRead {
            let n = data.len() - SECTOR;
            return self.read_buf_at(offset, &mut data[..n]);
        }
        self.read_buf_at(offset, data)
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
        assert!(offset > 0 && offset % BLOCK == 0 && offset + data.len() <= self.end);
        assert!(data.len() % BLOCK == 0 && (BLOCK..=self.transfer_size).contains(&data.len()));
        if let Some(hook) = self.on_stage.lock().unwrap().take() {
            hook();
        }
        let mut state = self.state.lock().unwrap();
        state.checkpoint_sizes.push(data.len());
        let publish = offset <= 64 * BLOCK && &data[32..36] == b"NXSB";
        if publish {
            state.io.push(Io::Publish);
        } else if offset >= self.data_start {
            state.io.push(Io::Data(offset, data.len()));
            if state.fault == Fault::SecondData
                && state
                    .io
                    .iter()
                    .filter(|op| matches!(op, Io::Data(..)))
                    .count()
                    == 2
            {
                drop(state);
                return self.store(offset, &data[..data.len() - SECTOR]);
            }
        } else {
            state.io.push(Io::Metadata);
            if state.fault == Fault::Metadata {
                return Err(Errno::EIO);
            }
        }
        if state.fault == Fault::ShortStage {
            drop(state);
            return self.store(offset, &data[..data.len() - SECTOR]);
        }
        if publish {
            assert_eq!(data.len(), BLOCK);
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
        drop(state);
        self.store(offset, data)
    }
    fn write_buf_at(&self, offset: usize, data: &[u8]) -> KResult<usize> {
        assert!(offset >= self.end + SECTOR && offset + data.len() <= self.capacity().unwrap());
        let mut state = self.state.lock().unwrap();
        state.journal_writes += 1;
        if offset < self.end + 3 * SECTOR {
            state.io.push(Io::Commit);
            if state.fault == Fault::MissingCommit
                || (state.fault == Fault::FailReset
                    && u64::from_le_bytes(data[16..24].try_into().unwrap()) == 1024)
            {
                return Err(Errno::EIO);
            }
        } else {
            state.io.push(Io::Log(offset, data.len()));
            if state.fault == Fault::ShortLog {
                drop(state);
                return self.store(offset, &data[..data.len() / (2 * SECTOR) * SECTOR]);
            }
            if state.fault == Fault::NoSpace {
                return Err(Errno::ENOSPC);
            }
        }
        drop(state);
        self.store(offset, data)
    }
    fn sync(&self) -> KResult<()> {
        let mut state = self.state.lock().unwrap();
        state.flushes += 1;
        state.io.push(Io::Flush);
        if state.fault == Fault::NextFlush {
            return Err(Errno::EIO);
        }
        Ok(())
    }
}

fn contents(inode: &Arc<dyn Inode>) -> Vec<u8> {
    let mut bytes = vec![0; inode.metadata().unwrap().size];
    assert_eq!(inode.read_at(0, &mut bytes), Ok(bytes.len()));
    bytes
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn hard_link_to_symlink_survives_replay_and_checkpoint() {
    use super::apfs::AppleFileSystemInode;

    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let source = root
        .create("original", Create::symlink("missing", 1000, 100))
        .unwrap();
    root.link("alias", &source).unwrap();
    root.sync().unwrap();
    let recovered = disk.mount(true);
    let check = |root: Arc<dyn Inode>| {
        let a = root.find("original").unwrap().metadata().unwrap();
        let alias = root.find("alias").unwrap();
        let b = alias.metadata().unwrap();
        assert_eq!(
            (b.inode, b.nlinks, b.type_),
            (a.inode, 2, FileType::SymLink)
        );
        assert_eq!(contents(&alias), b"missing");
    };
    check(recovered.root_inode());
    recovered.sync().unwrap();
    check(disk.mount(false).root_inode());
    let root = recovered.root_inode();
    root.unlink("original").unwrap();
    recovered.sync().unwrap();
    let alias = disk.mount(false).root_inode().find("alias").unwrap();
    assert_eq!(alias.metadata().unwrap().nlinks, 1);
    assert_eq!(contents(&alias), b"missing");
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn native_mount_and_reclaim() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let dir = root
        .create("dir", Create::root(FileType::Dir, 0o755))
        .unwrap();
    let file = dir
        .create("source", Create::root(FileType::File, 0o640))
        .unwrap();
    file.write_at(BLOCK - 1, b"abc").unwrap();
    root.link("copy", &file).unwrap();
    root.fs().unwrap().sync().unwrap();
    assert_eq!(disk.header(0), (1024, 2));
    assert_eq!(disk.header(1), (1024, 2));
    let image = disk.mount(false);
    assert!(image.has_native_checkpoint());
    let from_apfs = image.root_inode().lookup("dir/source").unwrap();
    assert_eq!(&contents(&from_apfs)[BLOCK - 2..], b"\0abc");
    assert_eq!(from_apfs.metadata().unwrap().nlinks, 2);
    // Keep an old fd live while reusing its former journal sectors.
    let other = root
        .create("other", Create::root(FileType::File, 0o644))
        .unwrap();
    other.write_at(0, &[77; BLOCK * 2]).unwrap();
    assert_eq!(&contents(&file)[BLOCK - 2..], b"\0abc");
    dir.unlink("source").unwrap();
    file.resize(BLOCK).unwrap();
    file.sync().unwrap();
    root.fs().unwrap().sync().unwrap();
    assert_eq!(disk.header(0), (1024, 3));
    assert_eq!(disk.state.lock().unwrap().publications, 2);
    let root = disk.mount(true).root_inode();
    let copy = root.find("copy").unwrap();
    assert_eq!(copy.metadata().unwrap().nlinks, 1);
    assert_eq!(contents(&copy)[BLOCK - 1], b'a');
    assert!(matches!(root.lookup("dir/source"), Err(Errno::ENOENT)));
    assert_eq!(contents(&root.find("other").unwrap()), vec![77; BLOCK * 2]);
    copy.write_at(0, b"updated").unwrap();
    copy.sync().unwrap();
    let root = disk.mount(true).root_inode();
    assert_eq!(&contents(&root.find("copy").unwrap())[..7], b"updated");
    root.fs().unwrap().sync().unwrap();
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
            let file = root
                .create("first", Create::root(FileType::File, 0o600))
                .unwrap();
            file.write_at(0, b"before").unwrap();
            root.fs().unwrap().sync().unwrap();
            file.write_at(0, b"after!").unwrap();
            root.create("second", Create::root(FileType::Dir, 0o755))
                .unwrap();
            disk.state.lock().unwrap().fault = fault;
            assert_eq!(root.fs().unwrap().sync(), Err(Errno::EIO));
            assert_eq!(file.write_at(0, b"later"), Err(Errno::EIO));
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
        root.create("third", Create::root(FileType::Dir, 0o755))
            .unwrap();
        root.fs().unwrap().sync().unwrap();
        assert!(disk.mount(false).root_inode().find("third").is_ok());
    }
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn oversized_catalog_replays_after_interrupted_publication_and_releases_space() {
    use super::apfs::AppleFileSystemInode;

    let disk = Disk::new();
    let fs = disk.mount(true);
    let capacity = fs.info().bavail;
    let log_capacity = fs.journal_info().unwrap().blocks;
    // Each inline target requires its own leaf. This exceeds the 7,015
    // block slot without writing any file data into the allocation pool.
    let target = "x".repeat(3200);
    {
        let root = fs.root_inode();
        let dir = &root;
        for i in 0..7020 {
            dir.create(&format!("link{i}"), Create::symlink(&target, 1000, 100))
                .unwrap();
        }
        // Until publication the redo log holds the inline targets. The
        // new metadata run must only reduce root space after publication.
        assert!(fs.journal_info().unwrap().bavail < log_capacity);
        assert_eq!(fs.info().bavail, capacity);
        fs.sync().unwrap();
        assert_eq!(disk.header(0), (1024, 2));
    }
    let remaining = fs.info().bavail;
    assert!(remaining + 7015 < capacity);
    assert_eq!(fs.journal_info().unwrap().bavail, log_capacity);
    drop(fs);
    let fs = disk.mount(true);
    assert_eq!(fs.info().bavail, remaining);
    assert_eq!(
        contents(&fs.root_inode().find("link7019").unwrap()),
        target.as_bytes()
    );
    fs.root_inode()
        .create("new", Create::root(FileType::File, 0o600))
        .unwrap()
        .write_at(0, b"data")
        .unwrap();
    let pending_free = fs.journal_info().unwrap().bfree;
    assert!(pending_free < log_capacity);
    assert_eq!(fs.info().bavail, remaining - 1);
    // Even the 128 MiB container, too small for a second full copy of
    // the tree, can stage this change without touching published nodes.
    {
        let mut state = disk.state.lock().unwrap();
        state.checkpoint_sizes.clear();
        state.fault = Fault::TearDescriptor;
    }
    assert_eq!(fs.sync(), Err(Errno::EIO));
    assert_eq!(fs.journal_info().unwrap().bavail, 0);
    {
        let mut state = disk.state.lock().unwrap();
        assert!(state.checkpoint_sizes.iter().sum::<usize>() < 128 * BLOCK);
        state.fault = Fault::None;
    }
    assert_eq!(fs.journal_info().unwrap().bfree, pending_free);
    drop(fs);
    let native = disk.mount(false).root_inode();
    assert!(native.find("new").is_err());
    assert_eq!(
        contents(&native.find("link7019").unwrap()),
        target.as_bytes()
    );
    drop(native);
    let replayed = disk.mount(true);
    assert_eq!(replayed.journal_info().unwrap().bavail, pending_free);
    assert_eq!(replayed.info().bavail, remaining - 1);
    let root = replayed.root_inode();
    assert_eq!(contents(&root.find("new").unwrap()), b"data");
    root.fs().unwrap().sync().unwrap();
    assert_eq!(replayed.journal_info().unwrap().bavail, log_capacity);
    assert_eq!(disk.header(0), (1024, 3));
    assert_eq!(disk.header(1), (1024, 3));
    // A truly oversized new fork still has to keep its log.
    let file = root.find("new").unwrap();
    file.resize(disk.end).unwrap();
    replayed.sync().unwrap();
    assert!(replayed.journal_info().unwrap().bavail < log_capacity);
    assert_eq!(
        contents(&disk.mount(false).root_inode().find("new").unwrap()),
        b"data"
    );
    file.resize(4).unwrap();
    for i in 6000..7020 {
        root.unlink(&format!("link{i}")).unwrap();
    }
    root.fs().unwrap().sync().unwrap();
    assert_eq!(replayed.journal_info().unwrap().bavail, log_capacity);
    assert_eq!(replayed.info().bavail, capacity - 1);
    let fs = disk.mount(false);
    assert_eq!(fs.info().bavail, capacity - 1);
    assert!(fs.root_inode().find("link7019").is_err());
    assert_eq!(contents(&fs.root_inode().find("new").unwrap()), b"data");
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn bulk_unlink_from_directory_snapshot_survives_replay_and_checkpoint() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let dir = root
        .create("batch", Create::root(FileType::Dir, 0o755))
        .unwrap();
    let other = root
        .create("other", Create::root(FileType::Dir, 0o755))
        .unwrap();
    // Make directory order differ from inode order.
    for i in 0..512 {
        let name = format!("file{:03}", (i * 37) % 512);
        let file = dir
            .create(&name, Create::root(FileType::File, 0o644))
            .unwrap();
        file.write_at(0, name.as_bytes()).unwrap();
    }
    other.link("keep", &dir.find("file123").unwrap()).unwrap();
    root.fs().unwrap().sync().unwrap();

    let root = disk.mount(true).root_inode();
    let dir = root.find("batch").unwrap();
    let entries = dir.list().unwrap();
    assert_eq!(entries.len(), 514);
    assert_eq!(entries[0].name, ".");
    assert_eq!(entries[1].name, "..");
    for (i, entry) in entries.into_iter().skip(2).enumerate() {
        assert_eq!(entry.kind, FileType::File);
        let (ino, name) = (entry.inode, entry.name);
        assert_eq!(name, format!("file{i:03}"));
        if i == 123 {
            assert_eq!(
                dir.list()
                    .unwrap()
                    .iter()
                    .find(|entry| entry.inode == ino)
                    .unwrap()
                    .name,
                name
            );
            assert_eq!(
                ino,
                root.lookup("other/keep").unwrap().metadata().unwrap().inode
            );
        }
        dir.unlink(&name).unwrap();
    }
    assert_eq!(dir.list().unwrap().len(), 2);
    root.unlink("batch").unwrap();
    root.sync().unwrap();

    for replay in [true, false] {
        let root = disk.mount(replay).root_inode();
        assert!(matches!(root.find("batch"), Err(Errno::ENOENT)));
        let keep = root.lookup("other/keep").unwrap();
        assert_eq!(contents(&keep), b"file123");
        assert_eq!(keep.metadata().unwrap().nlinks, 1);
        if replay {
            root.fs().unwrap().sync().unwrap();
        }
    }
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn repeated_lookup_observes_directory_moves_and_name_reuse() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let dir = root
        .create("source", Create::root(FileType::Dir, 0o755))
        .unwrap();
    root.create("target", Create::root(FileType::Dir, 0o755))
        .unwrap();
    let file = dir
        .create("item", Create::root(FileType::File, 0o600))
        .unwrap();
    file.write_at(0, b"first").unwrap();
    root.fs().unwrap().sync().unwrap();

    // First lookup after remount initializes the in-memory data and links.
    let root = disk.mount(false).root_inode();
    let dir = root.find("source").unwrap();
    let old = dir.find("item").unwrap();
    assert_eq!(contents(&old), b"first");
    let ino = |node: &Arc<dyn Inode>| node.metadata().unwrap().inode;
    assert_eq!(ino(&dir.find("..").unwrap()), ino(&root));
    let target = root.find("target").unwrap();
    root.rename("source", &target, "moved").unwrap();
    assert!(matches!(root.find("source"), Err(Errno::ENOENT)));
    let moved = target.find("moved").unwrap();
    assert_eq!(ino(&moved.find(".").unwrap()), ino(&dir));
    assert_eq!(ino(&moved.find("..").unwrap()), ino(&target));
    assert_eq!(ino(&moved.find("item").unwrap()), ino(&old));
    moved.unlink("item").unwrap();
    let new = moved
        .create("item", Create::root(FileType::File, 0o644))
        .unwrap();
    new.write_at(0, b"second").unwrap();
    assert_eq!(contents(&dir.find("item").unwrap()), b"second");
    assert_eq!(contents(&old), b"first");
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn unlinked_handles_only_pin_their_own_blocks_until_close() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let dir = root
        .create("removed", Create::root(FileType::Dir, 0o755))
        .unwrap();
    let fd = dir
        .create("tmp", Create::root(FileType::File, 0o600))
        .unwrap();
    fd.write_at(0, b"before").unwrap();
    root.fs().unwrap().sync().unwrap();
    fd.write_at(2, b"ZZ").unwrap();
    dir.unlink("tmp").unwrap();
    root.unlink("removed").unwrap();
    assert!(matches!(
        dir.create("late", Create::root(FileType::File, 0o600)),
        Err(Errno::ENOENT)
    ));
    root.fs().unwrap().sync().unwrap();
    assert_eq!(disk.state.lock().unwrap().publications, 2);
    assert_eq!(disk.header(0), (1024, 3));
    assert!(disk.mount(false).root_inode().find("removed").is_err());
    assert_eq!(contents(&fd), b"beZZre");
    assert!(matches!(
        disk.mount(true).root_inode().find("removed"),
        Err(Errno::ENOENT)
    ));
    drop(fd);
    root.fs().unwrap().sync().unwrap();
    assert_eq!(disk.header(0), (1024, 3));
    assert!(matches!(
        disk.mount(false).root_inode().find("removed"),
        Err(Errno::ENOENT)
    ));
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn oversize_live_set_keeps_the_log_and_retries_after_shrink() {
    let disk = Disk::new();
    let root = disk.mount(true).root_inode();
    let file = root
        .create("sparse", Create::root(FileType::File, 0o600))
        .unwrap();
    file.write_at(0, b"head").unwrap();
    file.resize(disk.end).unwrap();
    root.fs().unwrap().sync().unwrap();
    assert_eq!(disk.state.lock().unwrap().publications, 0);
    let root = disk.mount(true).root_inode();
    let file = root.find("sparse").unwrap();
    assert_eq!(file.metadata().unwrap().size, disk.end);
    file.resize(4).unwrap();
    root.fs().unwrap().sync().unwrap();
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
                    .create(&format!("file{i}"), Create::root(FileType::File, 0o600))
                    .unwrap();
                barrier.wait();
                for step in 0..8 {
                    file.write_at(step, &[i + step as u8]).unwrap();
                    if step % 2 == 0 {
                        file.sync().unwrap();
                    }
                }
                file.sync().unwrap();
            });
        }
    });
    let root = disk.mount(true).root_inode();
    root.fs().unwrap().sync().unwrap();
    let root = disk.mount(false).root_inode();
    for i in 0..4 {
        let file = root.find(&format!("file{i}")).unwrap();
        assert_eq!(contents(&file), (i..i + 8).collect::<Vec<u8>>());
    }
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn space_accounts_for_pending_writes_and_the_data_pool() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let before = fs.info();
    assert_eq!(before.blocks * before.bsize, disk.end);
    assert!(before.bavail > 0 && before.bavail < before.bfree);
    assert!(before.bfree < before.blocks);
    assert_eq!(before.bavail * BLOCK, disk.end - disk.data_start);
    let file = root
        .create("data", Create::root(FileType::File, 0o600))
        .unwrap();
    file.write_at(BLOCK, b"x").unwrap();
    root.link("alias", &file).unwrap();
    assert_eq!(fs.info().bavail, before.bavail - 2);
    assert_eq!(fs.info().bfree, before.bfree - 2);
    root.fs().unwrap().sync().unwrap();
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

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn statfs_tracks_cold_rename_replay_and_post_snapshot_growth() {
    use super::apfs::AppleFileSystemInode;
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let capacity = fs.info().bavail;
    for (name, blocks) in [("src", 2), ("dst", 3)] {
        let f = root
            .create(name, Create::root(FileType::File, 0o600))
            .unwrap();
        f.write_at((blocks - 1) * BLOCK, b"x").unwrap();
    }
    fs.sync().unwrap();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    assert_eq!(fs.info().bavail, capacity - 5);
    // The replaced inode has no FileData on this mount.
    root.rename("src", &root, "dst").unwrap();
    assert_eq!(fs.info().bavail, capacity - 2);
    let f = root.find("dst").unwrap();
    root.link("alias", &f).unwrap();
    root.unlink("dst").unwrap();
    assert_eq!(fs.info().bavail, capacity - 2);
    let node = f.downcast_ref::<AppleFileSystemInode>().unwrap();
    node.write_direct_at(3 * BLOCK, b"end").unwrap();
    assert_eq!(fs.info().bavail, capacity - 4);
    let fs = disk.mount(true);
    assert_eq!(fs.info().bavail, capacity - 4);
    let alias = fs.root_inode().find("alias").unwrap();
    alias.resize(BLOCK).unwrap();
    assert_eq!(fs.info().bavail, capacity - 1);
    *disk.on_stage.lock().unwrap() = Some(Box::new(move || {
        alias.write_at(4 * BLOCK, b"growth").unwrap();
    }));
    fs.sync().unwrap();
    assert_eq!(fs.info().bavail, capacity - 5);
    assert_eq!(disk.mount(false).info().bavail, capacity - 1);
    assert_eq!(disk.mount(true).info().bavail, capacity - 5);
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn symlink_survives_replay_native_checkpoint_rename_and_unlink() {
    use super::apfs::{meta::MAX_SYMLINK_TARGET, AppleFileSystemInode};
    let disk = Disk::new();
    let long = "l".repeat(MAX_SYMLINK_TARGET);
    {
        let root = disk.mount(true).root_inode();
        let dir = &root;
        assert!(dir.create("bad", Create::symlink("", 0, 0)).is_err());
        assert!(dir
            .create(
                "bad",
                Create::symlink(&"l".repeat(MAX_SYMLINK_TARGET + 1), 0, 0)
            )
            .is_err());
        assert!(root.find("bad").is_err());
        let link = dir
            .create("sym", Create::symlink("../target", 1000, 100))
            .unwrap();
        assert!(matches!(
            dir.create("sym", Create::symlink("other", 0, 0)),
            Err(Errno::EEXIST)
        ));
        assert!(link.write_at(0, b"replacement").is_err());
        assert!(link.resize(0).is_err());
        let meta = link.metadata().unwrap();
        assert_eq!((meta.uid, meta.gid), (1000, 100));
        link.update(Change::Checked(&|_| {
            Ok(Patch {
                gid: Some(101),
                ..Patch::default()
            })
        }))
        .unwrap();
        dir.create("long", Create::symlink(&long, 1000, 100))
            .unwrap();
        link.sync().unwrap();
    }
    let check = |root: &Arc<dyn Inode>, name: &str| {
        let link = root.find(name).unwrap();
        let m = link.metadata().unwrap();
        assert_eq!(m.type_, FileType::SymLink);
        assert_eq!((m.uid, m.gid, m.mode & 0o777), (1000, 101, 0o777));
        assert_eq!((m.size, m.nlinks), (9, 1));
        assert_eq!(contents(&link), b"../target");
        let mut part = [0; 3];
        assert_eq!(link.read_at(3, &mut part), Ok(3));
        assert_eq!(&part, b"tar");
        assert_eq!(contents(&root.find("long").unwrap()), long.as_bytes());
    };
    let root = disk.mount(true).root_inode();
    check(&root, "sym");
    root.fs().unwrap().sync().unwrap();
    assert_eq!(disk.header(0), (1024, 2));
    check(&disk.mount(false).root_inode(), "sym");
    let root = disk.mount(true).root_inode();
    root.rename("sym", &root, "moved").unwrap();
    root.fs().unwrap().sync().unwrap();
    check(&disk.mount(false).root_inode(), "moved");
    let root = disk.mount(true).root_inode();
    root.unlink("long").unwrap();
    root.unlink("moved").unwrap();
    root.fs().unwrap().sync().unwrap();
    let root = disk.mount(false).root_inode();
    for name in ["sym", "moved", "long"] {
        assert!(matches!(root.find(name), Err(Errno::ENOENT)));
    }
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn fifo_survives_journal_replay_and_native_checkpoint() {
    let disk = Disk::new();
    {
        let root = disk.mount(true).root_inode();
        let fifo = root
            .create("jobs", Create::root(FileType::NamedPipe, 0o600))
            .unwrap();
        fifo.update(Change::Checked(&|_| {
            Ok(Patch {
                uid: Some(1000),
                gid: Some(100),
                mode: Some(0o620),
                ..Patch::default()
            })
        }))
        .unwrap();
        fifo.sync().unwrap();
        assert!(fifo.write_at(0, b"not file data").is_err());
    }
    let check = |root: &Arc<dyn Inode>| {
        let meta = root.find("jobs").unwrap().metadata().unwrap();
        assert_eq!(meta.type_, FileType::NamedPipe);
        assert_eq!((meta.uid, meta.gid, meta.mode & 0o777), (1000, 100, 0o620));
        assert_eq!((meta.nlinks, meta.size, meta.blocks), (1, 0, 0));
    };
    let root = disk.mount(true).root_inode();
    check(&root);
    root.fs().unwrap().sync().unwrap();
    check(&disk.mount(false).root_inode());
    let root = disk.mount(true).root_inode();
    root.unlink("jobs").unwrap();
    root.fs().unwrap().sync().unwrap();
    assert!(matches!(
        disk.mount(false).root_inode().find("jobs"),
        Err(Errno::ENOENT)
    ));
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn delayed_commit_visibility_barriers_and_checkpoint_batches() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let file = root
        .create("batch", Create::root(FileType::File, 0o600))
        .unwrap();
    let mut expected = Vec::new();
    for i in 0..32 {
        let payload = vec![i; BLOCK];
        file.write_at(expected.len(), &payload).unwrap();
        expected.extend_from_slice(&payload);
    }
    file.write_at(BLOCK - 1, b"overlap").unwrap();
    expected[BLOCK - 1..BLOCK + 6].copy_from_slice(b"overlap");
    assert_eq!(contents(&file), expected);
    assert_eq!(disk.state.lock().unwrap().journal_writes, 0);
    assert!(matches!(
        disk.mount(true).root_inode().find("batch"),
        Err(Errno::ENOENT)
    ));
    file.sync().unwrap();
    file.sync().unwrap();
    {
        let state = disk.state.lock().unwrap();
        assert_eq!(
            (state.journal_writes, state.flushes, state.publications),
            (2, 2, 0)
        );
    }
    file.write_at(expected.len(), b"tail").unwrap();
    assert_eq!(
        contents(&disk.mount(true).root_inode().find("batch").unwrap()),
        expected
    );
    expected.extend_from_slice(b"tail");
    assert_eq!(contents(&file), expected);
    assert!(fs.try_writeback());
    assert_eq!(
        contents(&disk.mount(true).root_inode().find("batch").unwrap()),
        expected
    );
    fs.sync().unwrap();
    assert_eq!(
        contents(&disk.mount(false).root_inode().find("batch").unwrap()),
        expected
    );
    let state = disk.state.lock().unwrap();
    assert_eq!(state.publications, 1);
    assert!(
        state
            .checkpoint_sizes
            .iter()
            .filter(|&&n| n == 65536)
            .count()
            >= 2
    );
    assert_eq!(state.checkpoint_sizes.last(), Some(&BLOCK));
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn streamed_checkpoint_reuses_only_unchanged_published_data() {
    const LIMIT: usize = 1 << 20;
    let disk = Disk::with_transfer_size(LIMIT);
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let file = root
        .create("payload", Create::root(FileType::File, 0o600))
        .unwrap();
    let mut expected: Vec<u8> = (0..2 * LIMIT + 33).map(|i| (i % 251) as u8).collect();
    for (i, chunk) in expected.chunks(LIMIT).enumerate() {
        assert_eq!(file.write_at(i * LIMIT, chunk), Ok(chunk.len()));
    }
    fs.sync().unwrap();
    root.create("first", Create::root(FileType::Dir, 0o755))
        .unwrap();
    fs.sync().unwrap();
    {
        let mut state = disk.state.lock().unwrap();
        assert!(state.checkpoint_reads.contains(&LIMIT));
        assert!(state.checkpoint_sizes.contains(&LIMIT));
        state.checkpoint_reads.clear();
        state.checkpoint_sizes.clear();
    }
    root.create("second", Create::root(FileType::Dir, 0o755))
        .unwrap();
    fs.sync().unwrap();
    {
        let state = disk.state.lock().unwrap();
        assert_eq!(state.publications, 3);
        assert!(state.checkpoint_reads.is_empty());
        assert!(state.checkpoint_sizes.iter().sum::<usize>() < expected.len());
    }
    let check_native = |bytes: &[u8]| {
        let native = disk.mount(false).root_inode();
        assert!(native.find("second").is_ok());
        assert_eq!(contents(&native.find("payload").unwrap()), bytes);
    };
    check_native(&expected);
    // Overwrite across a DMA boundary without changing the file size.
    file.write_at(LIMIT - 1, b"different").unwrap();
    expected[LIMIT - 1..LIMIT + 8].copy_from_slice(b"different");
    fs.sync().unwrap();
    check_native(&expected);
    root.create("third", Create::root(FileType::Dir, 0o755))
        .unwrap();
    fs.sync().unwrap();
    check_native(&expected);
    // Regrowth must not expose the discarded suffix of a retained block.
    file.resize(LIMIT + 117).unwrap();
    file.resize(expected.len()).unwrap();
    expected[LIMIT + 117..].fill(0);
    fs.sync().unwrap();
    check_native(&expected);

    // The published extent map must also be reusable after a remount.
    let remounted = disk.mount(true);
    let root = remounted.root_inode();
    root.create("fourth", Create::root(FileType::Dir, 0o755))
        .unwrap();
    remounted.sync().unwrap();
    check_native(&expected);
    root.find("payload").unwrap().write_at(5, b"edit").unwrap();
    expected[5..9].copy_from_slice(b"edit");
    remounted.sync().unwrap();
    check_native(&expected);
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn failed_staging_preserves_all_published_extents() {
    for fault in [Fault::NextFlush, Fault::ShortStage, Fault::ShortRead] {
        let disk = Disk::new();
        let fs = disk.mount(true);
        let root = fs.root_inode();
        let a = root
            .create("a", Create::root(FileType::File, 0o600))
            .unwrap();
        let b = root
            .create("b", Create::root(FileType::File, 0o600))
            .unwrap();
        a.write_at(0, &[11; BLOCK]).unwrap();
        b.write_at(0, &[22; BLOCK * 2]).unwrap();
        fs.sync().unwrap();
        root.create("second", Create::root(FileType::Dir, 0o755))
            .unwrap();
        fs.sync().unwrap();
        // Growing a must leave the published copies of both files intact.
        // Fail during staging after the redo log is already durable.
        a.write_at(BLOCK, &[33; BLOCK]).unwrap();
        a.sync().unwrap();
        disk.state.lock().unwrap().fault = fault;
        assert_eq!(fs.sync(), Err(Errno::EIO));
        disk.state.lock().unwrap().fault = Fault::None;
        assert_eq!(disk.state.lock().unwrap().publications, 2);
        let replay = disk.mount(true).root_inode();
        assert_eq!(contents(&replay.find("a").unwrap())[BLOCK], 33);
        assert_eq!(contents(&replay.find("b").unwrap()), [22; BLOCK * 2]);
        // Restore the previous layout and retry without remounting the writer.
        a.resize(BLOCK).unwrap();
        fs.sync().unwrap();
        let native = disk.mount(false).root_inode();
        assert_eq!(contents(&native.find("a").unwrap()), [11; BLOCK]);
        assert_eq!(contents(&native.find("b").unwrap()), [22; BLOCK * 2]);
    }
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn failed_writeback_is_reported_and_pending_data_is_still_readable() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let file = fs
        .root_inode()
        .create("file", Create::root(FileType::File, 0o600))
        .unwrap();
    file.write_at(0, b"old").unwrap();
    file.sync().unwrap();
    file.write_at(0, b"new").unwrap();
    disk.state.lock().unwrap().fault = Fault::NextFlush;
    assert!(fs.try_writeback());
    assert_eq!(file.sync(), Err(Errno::EIO));
    assert_eq!(file.write_at(3, b"!"), Err(Errno::EIO));
    assert_eq!(fs.sync(), Err(Errno::EIO));
    assert_eq!(contents(&file), b"new");
    assert_eq!(
        contents(&disk.mount(true).root_inode().find("file").unwrap()),
        b"old"
    );
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn timestamps_survive_replay_and_reads_do_not_dirty_the_volume() {
    use super::apfs::AppleFileSystemInode;
    use crate::vfs::Timestamp;
    use std::time::Duration;

    let disk = Disk::new();
    let fs = disk.mount(true);
    let file = fs
        .root_inode()
        .create("header.h", Create::root(FileType::File, 0o600))
        .unwrap();
    let mut meta = file.metadata().unwrap();
    meta.mtime = Timestamp {
        sec: -1,
        nsec: 999_000_001,
    };
    meta.ctime = Timestamp {
        sec: meta.ctime.sec + 200,
        nsec: 543,
    };
    file.update(Change::Checked(&|_| {
        Ok(Patch {
            mtime: Some(meta.mtime),
            ctime: Some(meta.ctime),
            ..Patch::default()
        })
    }))
    .unwrap();
    file.sync().unwrap();
    meta.atime = Timestamp {
        sec: 100,
        nsec: 123,
    };
    file.update(Change::Checked(&|_| {
        Ok(Patch {
            atime: Some(meta.atime),
            ..Patch::default()
        })
    }))
    .unwrap();
    file.sync().unwrap();
    let check = |node: Arc<dyn Inode>| {
        let disk = node.metadata().unwrap();
        assert_eq!(
            (disk.atime, disk.mtime, disk.ctime),
            (meta.atime, meta.mtime, meta.ctime)
        );
    };
    check(disk.mount(true).root_inode().find("header.h").unwrap());
    fs.sync().unwrap();
    check(disk.mount(false).root_inode().find("header.h").unwrap());
    let before = disk.state.lock().unwrap().journal_writes;
    let node = file.downcast_ref::<AppleFileSystemInode>().unwrap();
    for sec in 100..1100 {
        assert!(!node.access_due(Duration::from_secs(sec)));
        node.access_at(Duration::from_secs(sec));
    }
    assert_eq!(file.metadata().unwrap().atime, meta.atime);
    assert!(node.access_due(Duration::from_secs(86_501)));
    node.access_at(Duration::from_secs(86_501));
    assert!(!node.access_due(Duration::from_secs(86_502)));
    assert_eq!(file.metadata().unwrap().atime.sec, 86_501);
    file.sync().unwrap();
    fs.sync().unwrap();
    assert_eq!(disk.state.lock().unwrap().journal_writes, before);
    meta.mtime.sec = 300;
    file.update(Change::Checked(&|_| {
        Ok(Patch {
            atime: Some(meta.atime),
            mtime: Some(meta.mtime),
            ..Patch::default()
        })
    }))
    .unwrap();
    assert!(node.access_due(Duration::from_secs(400)));
    node.access_at(Duration::from_secs(400));
    assert_eq!(file.metadata().unwrap().atime.sec, 400);
}

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn buffered_pages_coalesce_across_the_log_batch_boundary() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let file = fs
        .root_inode()
        .create("limit", Create::root(FileType::File, 0o600))
        .unwrap();
    let persisted = || contents(&disk.mount(true).root_inode().find("limit").unwrap());
    // One MiB of adjacent pages fits in the cache. No addresses are
    // assigned until writeback, even across the old log batch boundary.
    let chunk = vec![0x55; MIB / 2];
    file.write_at(0, &chunk).unwrap();
    assert_eq!(disk.state.lock().unwrap().journal_writes, 0);
    file.write_at(chunk.len(), &chunk).unwrap();
    assert!(contents(&file) == vec![0x55; MIB]);
    assert!(matches!(
        disk.mount(true).root_inode().find("limit"),
        Err(Errno::ENOENT)
    ));
    assert_eq!(disk.state.lock().unwrap().journal_writes, 0);
    assert_eq!(disk.state.lock().unwrap().flushes, 0);
    assert!(fs.try_writeback());
    assert!(persisted() == vec![0x55; MIB]);
    assert_eq!(disk.state.lock().unwrap().journal_writes, 3);
    let large = vec![0xaa; 1024 * 1024 + 1];
    assert_eq!(file.write_at(0, &large).unwrap(), large.len() - 1);
    assert!(contents(&file) == large[..large.len() - 1]);
    assert!(persisted() == vec![0x55; MIB]);
    assert_eq!(disk.state.lock().unwrap().journal_writes, 3);
    let mut bytes = [0; 6];
    file.write_at(BLOCK, b"ok").unwrap();
    assert_eq!(file.read_at(BLOCK - 2, &mut bytes).unwrap(), 6);
    assert_eq!(bytes, [0xaa, 0xaa, b'o', b'k', 0xaa, 0xaa]);
    file.sync().unwrap();
    assert_eq!(persisted(), contents(&file));
    assert_eq!(disk.state.lock().unwrap().journal_writes, 6);
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn direct_io_preserves_buffered_changes_and_spans_dma_boundaries() {
    use super::apfs::AppleFileSystemInode;
    let disk = Disk::new();
    let fs = disk.mount(true);
    let file = fs
        .root_inode()
        .create("direct", Create::root(FileType::File, 0o600))
        .unwrap();
    let node = file.downcast_ref::<AppleFileSystemInode>().unwrap();
    file.write_at(0, b"abc").unwrap();
    let mut prefix = [0; 3];
    assert_eq!(node.read_direct_at(0, &mut prefix).unwrap(), 3);
    assert_eq!(&prefix, b"abc");
    let input: Vec<u8> = (0..4 * 1024 * 1024 + 1).map(|i| (i % 251) as u8).collect();
    let n = node.write_direct_at(3, &input).unwrap();
    assert_eq!(n, input.len() - 1);
    assert_eq!(disk.state.lock().unwrap().flushes, 2);
    let mut expected = b"abc".to_vec();
    expected.extend_from_slice(&input[..n]);
    assert_eq!(
        contents(&disk.mount(true).root_inode().find("direct").unwrap()),
        expected
    );
    file.write_at(1024 * 1024 - 39, b"patch").unwrap();
    expected[1024 * 1024 - 39..1024 * 1024 - 34].copy_from_slice(b"patch");
    let mut actual = vec![0; expected.len()];
    assert_eq!(node.read_direct_at(0, &mut actual).unwrap(), expected.len());
    assert_eq!(actual, expected);
    fs.sync().unwrap();
    assert_eq!(
        contents(&disk.mount(false).root_inode().find("direct").unwrap()),
        expected
    );
    disk.state.lock().unwrap().fault = Fault::NextFlush;
    assert_eq!(node.write_direct_at(0, &input), Err(Errno::EIO));
    assert_eq!(contents(&file), expected);
    assert_eq!(file.sync(), Err(Errno::EIO));
}

#[path = "transactions.rs"]
mod transactions;

#[test]
#[ignore = "requires a fresh 128 or 400 MiB Linux mkapfs image named untitled"]
fn unicode_directory_keys_survive_native_remount_and_defer_conflicts() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let names = ["oﬃce", "Σίσυφος", "Straße", "目录", "Cafe\u{301}", "Աﬓ"];
    for name in names {
        let file = root
            .create(name, Create::root(FileType::File, 0o600))
            .unwrap();
        assert_eq!(file.write_at(0, name.as_bytes()), Ok(name.len()));
    }
    fs.sync().unwrap();
    let native = disk.mount(false).root_inode();
    for name in names {
        assert_eq!(contents(&native.find(name).unwrap()), name.as_bytes());
    }

    // Both mkapfs profiles normalize to NFD and require Unicode 9.
    for name in ["Café", "\u{1fae0}"] {
        root.create(name, Create::root(FileType::File, 0o600))
            .unwrap();
        fs.sync().unwrap();
        assert!(disk.mount(false).root_inode().find(name).is_err());
        let replayed = disk.mount(true).root_inode();
        assert!(replayed.find(name).is_ok());
        assert_eq!(
            contents(&replayed.find("Cafe\u{301}").unwrap()),
            "Cafe\u{301}".as_bytes()
        );
        root.unlink(name).unwrap();
        fs.sync().unwrap();
    }

    // Full case folding also expands ligatures. NFD alone keeps them distinct.
    root.create("office", Create::root(FileType::File, 0o600))
        .unwrap();
    fs.sync().unwrap();
    let native = disk.mount(false).root_inode();
    assert_eq!(contents(&native.find("oﬃce").unwrap()), "oﬃce".as_bytes());
    assert!(contents(&native.find("office").unwrap()).is_empty());
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn case_conflict_replays_after_torn_checkpoint_and_reclaims_the_log() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let capacity = fs.journal_info().unwrap().blocks;
    let root = fs.root_inode();
    let dir = root
        .create("Docs", Create::root(FileType::Dir, 0o755))
        .unwrap();
    let upper = "fn.Q6_P_equals_P.html";
    let lower = "fn.Q6_p_equals_p.html";
    dir.create(upper, Create::root(FileType::File, 0o600))
        .unwrap()
        .write_at(0, b"upper")
        .unwrap();
    dir.create("Archive", Create::root(FileType::File, 0o600))
        .unwrap()
        .write_at(0, b"tar")
        .unwrap();
    fs.sync().unwrap();
    dir.create(lower, Create::root(FileType::File, 0o600))
        .unwrap()
        .write_at(0, b"lower")
        .unwrap();
    disk.state.lock().unwrap().fault = Fault::TearDescriptor;
    assert_eq!(fs.sync(), Err(Errno::EIO));
    disk.state.lock().unwrap().fault = Fault::None;

    // The previous volume flags and keys must still agree. Recovery sees
    // both spellings and can rebuild a full catalog from the old log.
    let old = disk.mount(false).root_inode().find("Docs").unwrap();
    assert_eq!(contents(&old.find(upper).unwrap()), b"upper");
    assert!(old.find(lower).is_err());
    let recovered = disk.mount(true);
    assert!(recovered.journal_info().unwrap().bavail < capacity);
    recovered.sync().unwrap();
    assert_eq!(recovered.journal_info().unwrap().bavail, capacity);
    let root = recovered.root_inode();
    root.find("Docs")
        .unwrap()
        .rename("Archive", &root, "Archive")
        .unwrap();
    recovered.sync().unwrap();
    assert_eq!(recovered.journal_info().unwrap().bavail, capacity);
    let native = disk.mount(false).root_inode();
    let dir = native.find("Docs").unwrap();
    assert_eq!(contents(&dir.find(upper).unwrap()), b"upper");
    assert_eq!(contents(&dir.find(lower).unwrap()), b"lower");
    assert!(dir.find("Archive").is_err());
    assert_eq!(contents(&native.find("Archive").unwrap()), b"tar");
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn concurrent_suffix_survives_both_sides_of_publication() {
    use std::{sync::mpsc, time::Duration};
    for fault in [
        Fault::None,
        Fault::TearDescriptor,
        Fault::FailPublicationFlush,
    ] {
        let disk = Disk::new();
        let fs = disk.mount(true);
        let root = fs.root_inode();
        let file = root
            .create("file", Create::root(FileType::File, 0o600))
            .unwrap();
        file.write_at(0, b"abcdefghij").unwrap();
        root.link("alias", &file).unwrap();
        let (staged, ready) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        *disk.on_stage.lock().unwrap() = Some(Box::new(move || {
            staged.send(()).unwrap();
            paused.recv_timeout(Duration::from_secs(10)).unwrap();
        }));
        let worker = fs.clone();
        let task = std::thread::spawn(move || worker.sync());
        ready.recv_timeout(Duration::from_secs(10)).unwrap();
        file.resize(5).unwrap();
        file.resize(10).unwrap();
        file.write_at(2, b"XY").unwrap();
        file.write_at(8, b"Z").unwrap();
        assert_eq!(contents(&file), b"abXYe\0\0\0Z\0");
        root.create("tmp", Create::root(FileType::File, 0o644))
            .unwrap()
            .write_at(0, b"new")
            .unwrap();
        root.rename("tmp", &root, "result").unwrap();
        file.sync().unwrap();
        disk.state.lock().unwrap().fault = fault;
        resume.send(()).unwrap();
        let result = task.join().unwrap();
        assert_eq!(result.is_ok(), fault == Fault::None);
        disk.state.lock().unwrap().fault = Fault::None;
        if fault != Fault::TearDescriptor {
            let native = disk.mount(false).root_inode();
            assert_eq!(contents(&native.find("file").unwrap()), b"abcdefghij");
            assert!(native.find("result").is_err());
        }
        if fault == Fault::None {
            assert_eq!(contents(&file), b"abXYe\0\0\0Z\0");
            file.write_at(0, b"A").unwrap();
            file.sync().unwrap();
        }
        let recovered = disk.mount(true);
        let root = recovered.root_inode();
        let expected = if fault == Fault::None {
            b"AbXYe\0\0\0Z\0"
        } else {
            b"abXYe\0\0\0Z\0"
        };
        assert_eq!(contents(&root.find("alias").unwrap()), expected);
        assert_eq!(contents(&root.find("result").unwrap()), b"new");
        recovered.sync().unwrap();
        let native = disk.mount(false).root_inode();
        assert_eq!(contents(&native.find("result").unwrap()), b"new");
        assert_eq!(contents(&native.find("file").unwrap()), expected);
        assert_eq!(
            disk.mount(true).journal_info().unwrap().bavail,
            (JOURNAL_SIZE - 1024) / SECTOR
        );
    }
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn incremental_updates_survive_ring_wrap_and_name_conflicts() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let dir = root
        .create("stable", Create::root(FileType::Dir, 0o700))
        .unwrap();
    for i in 0..2048 {
        let f = dir
            .create(&format!("file{i:04}"), Create::root(FileType::File, 0o600))
            .unwrap();
        f.write_at(0, &(i as u32).to_le_bytes()).unwrap();
    }
    let edit = dir.find("file1234").unwrap();
    let hard = root
        .create("hard", Create::root(FileType::File, 0o600))
        .unwrap();
    hard.write_at(0, b"original").unwrap();
    root.link("alias", &hard).unwrap();
    let first_log = fs.journal_info().unwrap().blocks;
    fs.sync().unwrap();
    let full = disk
        .state
        .lock()
        .unwrap()
        .checkpoint_sizes
        .iter()
        .sum::<usize>();
    root.unlink("alias").unwrap();
    drop(hard);
    let scratch = root
        .create("scratch", Create::root(FileType::Dir, 0o700))
        .unwrap();
    scratch
        .create("dest", Create::root(FileType::File, 0o666))
        .unwrap();
    dir.rename("file0001", &scratch, "dest").unwrap();
    fs.sync().unwrap();
    let read = disk.mount(false).root_inode();
    assert_eq!(
        contents(&read.lookup("scratch/dest").unwrap()),
        1u32.to_le_bytes()
    );
    assert_eq!(read.find("hard").unwrap().metadata().unwrap().nlinks, 1);
    assert!(read.find("alias").is_err());
    drop(read);
    for i in 0..35u32 {
        disk.state.lock().unwrap().checkpoint_sizes.clear();
        edit.write_at(0, &i.to_le_bytes()).unwrap();
        fs.sync().unwrap();
        let written = disk
            .state
            .lock()
            .unwrap()
            .checkpoint_sizes
            .iter()
            .sum::<usize>();
        assert!(written < 64 * BLOCK && written * 8 < full);
        assert_eq!(fs.journal_info().unwrap().bavail, first_log);
    }
    dir.create("FILE1234", Create::root(FileType::File, 0o600))
        .unwrap()
        .write_at(0, b"distinct")
        .unwrap();
    fs.sync().unwrap();
    assert_eq!(fs.journal_info().unwrap().bavail, first_log);
    let native = disk.mount(false).root_inode().find("stable").unwrap();
    assert_eq!(contents(&native.find("FILE1234").unwrap()), b"distinct");
    assert_eq!(
        contents(&native.find("file1234").unwrap()),
        34u32.to_le_bytes()
    );
    dir.unlink("FILE1234").unwrap();
    fs.sync().unwrap();
    assert_eq!(fs.journal_info().unwrap().bavail, first_log);
    let fs = disk.mount(true);
    let dir = fs.root_inode().find("stable").unwrap();
    assert!(dir.find("file0001").is_err());
    for i in 0..2048u32 {
        if i != 1 {
            let expected = if i == 1234 { 34 } else { i };
            assert_eq!(
                contents(&dir.find(&format!("file{i:04}")).unwrap()),
                expected.to_le_bytes()
            );
        }
    }
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn retry_merges_edits_on_both_sides_of_a_failed_incremental_snapshot() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    for i in 0..64 {
        root.create(&format!("f{i}"), Create::root(FileType::File, 0o600))
            .unwrap()
            .write_at(0, b"old")
            .unwrap();
    }
    fs.sync().unwrap();
    root.find("f0").unwrap().write_at(0, b"first").unwrap();
    let live = root.clone();
    *disk.on_stage.lock().unwrap() = Some(Box::new(move || {
        live.find("f1").unwrap().write_at(0, b"second").unwrap();
        live.rename("f2", &live, "renamed").unwrap();
        live.sync().unwrap();
    }));
    disk.state.lock().unwrap().fault = Fault::ShortStage;
    assert_eq!(fs.sync(), Err(Errno::EIO));
    disk.state.lock().unwrap().fault = Fault::None;
    let old = disk.mount(false).root_inode();
    assert_eq!(contents(&old.find("f0").unwrap()), b"old");
    assert_eq!(contents(&old.find("f1").unwrap()), b"old");
    assert!(old.find("renamed").is_err());
    let verify = |view: Arc<dyn Inode>| {
        assert_eq!(contents(&view.find("f0").unwrap()), b"first");
        assert_eq!(contents(&view.find("f1").unwrap()), b"second");
        assert!(view.find("f2").is_err());
        assert_eq!(contents(&view.find("renamed").unwrap()), b"old");
    };
    verify(disk.mount(true).root_inode());
    fs.sync().unwrap();
    verify(disk.mount(false).root_inode());
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn concurrent_suffix_preserves_untouched_and_direct_writes_across_two_rotations() {
    use super::apfs::AppleFileSystemInode;
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    for i in 0..32 {
        root.create(&format!("f{i}"), Create::root(FileType::File, 0o600))
            .unwrap()
            .write_at(0, b"old-value")
            .unwrap();
    }
    fs.sync().unwrap();
    for round in 0..2 {
        root.find("f0").unwrap().write_at(0, &[round]).unwrap();
        let child = root.clone();
        *disk.on_stage.lock().unwrap() = Some(Box::new(move || {
            let prior = child.find("f1").unwrap();
            let direct = prior.downcast_ref::<AppleFileSystemInode>().unwrap();
            direct.write_direct_at(0, &[round + 5]).unwrap();
            child.find("f0").unwrap().write_at(3, b"suffix").unwrap();
            child.find("f2").unwrap().resize(2).unwrap();
            child.find("f2").unwrap().resize(8).unwrap();
        }));
        fs.sync().unwrap();
        let old = disk.mount(false).root_inode();
        assert_eq!(contents(&old.find("f0").unwrap())[0], round);
        assert_eq!(
            contents(&old.find("f1").unwrap())[0],
            if round == 0 { b'o' } else { 5 }
        );
        let recovered = disk.mount(true).root_inode();
        for view in [&root, &recovered] {
            assert_eq!(
                contents(&view.find("f0").unwrap()),
                [&[round][..], b"ldsuffix"].concat()
            );
            assert_eq!(contents(&view.find("f1").unwrap())[0], round + 5);
            assert_eq!(contents(&view.find("f2").unwrap()), b"ol\0\0\0\0\0\0");
        }
    }
    fs.sync().unwrap();
    let native = disk.mount(false).root_inode();
    assert_eq!(contents(&native.find("f1").unwrap())[0], 6);
    assert_eq!(contents(&native.find("f2").unwrap()), b"ol\0\0\0\0\0\0");
}

#[path = "writeback.rs"]
mod writeback;

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn orphan_keeps_native_and_journal_bytes_after_reuse_and_releases_on_close() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let fd = root
        .create("old", Create::root(FileType::File, 0o600))
        .unwrap();
    let mut expected = vec![0x37; 48 * BLOCK];
    fd.write_at(0, &expected).unwrap();
    fs.sync().unwrap();
    fd.write_at(97, &vec![0x62; 19 * BLOCK]).unwrap();
    expected[97..97 + 19 * BLOCK].fill(0x62);
    fd.sync().unwrap();
    fd.write_at(101, b"page").unwrap();
    expected[101..105].copy_from_slice(b"page");
    root.unlink("old").unwrap();
    fs.sync().unwrap();
    assert!(disk.mount(false).root_inode().find("old").is_err());
    let next = root
        .create("next", Create::root(FileType::File, 0o600))
        .unwrap();
    for round in 0..5 {
        next.write_at(0, &vec![round; 80 * BLOCK]).unwrap();
        fs.sync().unwrap();
        assert_eq!(contents(&fd), expected);
        assert_eq!(disk.header(0).0, 1024);
        assert_eq!(
            contents(&disk.mount(false).root_inode().find("next").unwrap()),
            vec![round; 80 * BLOCK]
        );
    }
    fd.resize(83).unwrap();
    fd.resize(1000).unwrap();
    expected.truncate(83);
    expected.resize(1000, 0);
    next.write_at(0, &vec![7; 80 * BLOCK]).unwrap();
    fs.sync().unwrap();
    assert_eq!(contents(&fd), expected);
    drop(fd);
    disk.state.lock().unwrap().io.clear();
    next.write_at(0, &[9; BLOCK]).unwrap();
    fs.sync().unwrap();
    assert!(disk
        .state
        .lock()
        .unwrap()
        .io
        .contains(&Io::Data(disk.data_start, BLOCK)));
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn orphan_created_during_staging_survives_suffix_rotation() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let orphan = root
        .create("out", Create::root(FileType::File, 0o644))
        .unwrap();
    orphan.write_at(0, b"before").unwrap();
    let src = root
        .create("obj", Create::root(FileType::File, 0o644))
        .unwrap();
    src.write_at(0, b"new").unwrap();
    let worker = root.clone();
    *disk.on_stage.lock().unwrap() = Some(Box::new(move || {
        let old = worker.find("out").unwrap();
        old.write_at(3, b"LATE").unwrap();
        old.sync().unwrap();
        worker.rename("obj", &worker, "out").unwrap();
    }));
    fs.sync().unwrap();
    assert_eq!(disk.state.lock().unwrap().publications, 1);
    assert_eq!(contents(&orphan), b"befLATE");
    assert_eq!(
        contents(&disk.mount(true).root_inode().find("out").unwrap()),
        b"new"
    );
    fs.sync().unwrap();
    assert_eq!(disk.header(1).0, 1024);
    for i in 0..3 {
        src.write_at(0, &[i; 12 * BLOCK]).unwrap();
        fs.sync().unwrap();
        assert_eq!(contents(&orphan), b"befLATE");
    }
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn orphan_copy_failure_never_recycles_its_source() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let fd = root
        .create("deleted", Create::root(FileType::File, 0o600))
        .unwrap();
    let payload = vec![0x49; CHUNK + 12];
    fd.write_at(0, &payload).unwrap();
    fd.sync().unwrap();
    root.unlink("deleted").unwrap();
    disk.state.lock().unwrap().fault = Fault::ShortRead;
    assert_eq!(fs.sync(), Err(Errno::EIO));
    assert_eq!(disk.state.lock().unwrap().publications, 0);
    let log = fs.journal_info().unwrap();
    assert!(log.bfree < log.blocks);
    disk.state.lock().unwrap().fault = Fault::None;
    assert_eq!(contents(&fd), payload);
    assert!(disk.mount(true).root_inode().find("deleted").is_err());
    fs.sync().unwrap();
    assert_eq!(fs.journal_info().unwrap().bfree, log.blocks);
    assert_eq!(contents(&fd), payload);
    let pinned = fs.info().bavail;
    drop(fd);
    assert_eq!(fs.info().bavail, pinned + payload.len().div_ceil(BLOCK));
}

#[test]
#[ignore = "requires a fresh Linux mkapfs image named untitled"]
fn incremental_names_follow_links_replacement_and_concurrent_creation() {
    use super::apfs::AppleFileSystemInode;
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let a = root
        .create("a", Create::root(FileType::Dir, 0o755))
        .unwrap();
    let b = root
        .create("b", Create::root(FileType::Dir, 0o755))
        .unwrap();
    let symlink = |name| {
        root.create(name, Create::symlink("b/out", 1000, 100))
            .unwrap();
    };
    symlink("stable");
    symlink("move-me");
    let f = a
        .create("original", Create::root(FileType::File, 0o600))
        .unwrap();
    f.write_at(0, b"first").unwrap();
    let stale = b
        .create("out", Create::root(FileType::File, 0o600))
        .unwrap();
    stale.write_at(0, b"stale").unwrap();
    for i in 0..64 {
        let name = format!("keep-{i}");
        let stable = root
            .create(&name, Create::root(FileType::File, 0o600))
            .unwrap();
        root.link(&format!("link-{i}"), &stable).unwrap();
    }
    fs.sync().unwrap();
    let free = fs.journal_info().unwrap().blocks;
    b.link("alias", &f).unwrap();
    a.rename("original", &b, "out").unwrap();
    let live = a.clone();
    *disk.on_stage.lock().unwrap() = Some(Box::new(move || {
        let next = live
            .create("next", Create::root(FileType::File, 0o600))
            .unwrap();
        next.write_at(0, b"second").unwrap();
        next.sync().unwrap();
    }));
    fs.sync().unwrap();
    let native = disk.mount(false).root_inode();
    assert!(native.lookup("a/original").is_err());
    assert!(native.lookup("a/next").is_err());
    assert_eq!(contents(&native.lookup("b/out").unwrap()), b"first");
    assert_eq!(
        native.lookup("b/alias").unwrap().metadata().unwrap().nlinks,
        2
    );
    assert_eq!(contents(&stale), b"stale");
    let recovered = disk.mount(true).root_inode();
    assert_eq!(contents(&recovered.lookup("a/next").unwrap()), b"second");
    assert_eq!(contents(&recovered.lookup("b/alias").unwrap()), b"first");
    b.unlink("out").unwrap();
    f.write_at(0, b"third").unwrap();
    b.rename("alias", &b, "out").unwrap();
    root.rename("move-me", &a, "moved").unwrap();
    a.create("fifo", Create::root(FileType::NamedPipe, 0o600))
        .unwrap();
    b.create("tmp", Create::root(FileType::Dir, 0o700)).unwrap();
    fs.sync().unwrap();
    assert_eq!(fs.journal_info().unwrap().bavail, free);
    let native = disk.mount(false).root_inode();
    assert!(native.lookup("b/alias").is_err());
    assert_eq!(
        native.lookup("b/out").unwrap().metadata().unwrap().nlinks,
        1
    );
    assert_eq!(contents(&native.lookup("b/out").unwrap()), b"third");
    assert_eq!(contents(&native.lookup("a/next").unwrap()), b"second");
    assert_eq!(
        native.find("keep-17").unwrap().metadata().unwrap().nlinks,
        2
    );
    assert_eq!(contents(&native.find("stable").unwrap()), b"b/out");
    assert_eq!(contents(&native.lookup("a/moved").unwrap()), b"b/out");
    assert_eq!(
        native.lookup("a/fifo").unwrap().metadata().unwrap().type_,
        FileType::NamedPipe
    );
    a.unlink("fifo").unwrap();
    b.unlink("tmp").unwrap();
    a.unlink("moved").unwrap();
    fs.sync().unwrap();
    assert_eq!(fs.journal_info().unwrap().bavail, free);
    let native = disk.mount(false).root_inode();
    assert!(native.lookup("a/moved").is_err());
    assert!(native.lookup("a/fifo").is_err());
    assert!(native.lookup("b/tmp").is_err());
    assert_eq!(contents(&native.find("stable").unwrap()), b"b/out");
}
