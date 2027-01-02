//! Delayed data allocation, pressure and recovery on the sector-map device.
use super::*;

fn body_bytes(disk: &Disk) -> usize {
    disk.state
        .lock()
        .unwrap()
        .io
        .iter()
        .map(|op| match op {
            Io::Log(_, len) => *len,
            _ => 0,
        })
        .sum()
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn repeated_writes_charge_one_page_and_emit_one_record() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let file = root
        .create("obj", Create::root(FileType::File, 0o600))
        .unwrap();
    root.link("other", &file).unwrap();
    fs.sync().unwrap();
    disk.state.lock().unwrap().io.clear();
    let other = root.find("other").unwrap();
    let start = fs.journal_info().unwrap().bfree;
    for i in 0..1024 {
        let f = if i % 2 == 0 { &file } else { &other };
        assert_eq!(f.write_at(0, &[i as u8; BLOCK]), Ok(BLOCK));
    }
    assert_eq!(body_bytes(&disk), 0);
    assert_eq!(fs.journal_info().unwrap().bfree, start - 9);
    assert_eq!(contents(&other), [255; BLOCK]);
    other.sync().unwrap();
    assert_eq!(body_bytes(&disk), BLOCK + SECTOR);
    assert_eq!(
        contents(&disk.mount(true).root_inode().find("obj").unwrap()),
        [255; BLOCK]
    );
    // The gap between two edits must come from the journal, even before
    // the first data checkpoint and across a later truncate/regrowth.
    file.write_at(1, b"abc").unwrap();
    other.write_at(BLOCK - 3, b"xyz").unwrap();
    other.resize(BLOCK - 1).unwrap();
    file.resize(BLOCK + 3).unwrap();
    let mut expected = vec![255; BLOCK - 1];
    expected[1..4].copy_from_slice(b"abc");
    expected[BLOCK - 3..].copy_from_slice(b"xy");
    expected.resize(BLOCK + 3, 0);
    file.sync().unwrap();
    assert_eq!(
        contents(&disk.mount(true).root_inode().find("other").unwrap()),
        expected
    );
    fs.sync().unwrap();
    assert_eq!(
        contents(&disk.mount(false).root_inode().find("obj").unwrap()),
        expected
    );
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn deleted_temporary_only_logs_namespace_and_last_link_cancels_reservation() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let empty = fs.journal_info().unwrap().bfree;
    let file = root
        .create("tmp", Create::root(FileType::File, 0o600))
        .unwrap();
    let chunk = vec![0x42; MIB];
    for i in 0..4 {
        file.write_at(i * MIB, &chunk).unwrap();
    }
    assert!(empty - fs.journal_info().unwrap().bfree > 4 * MIB / SECTOR);
    assert_eq!(body_bytes(&disk), 0);
    root.unlink("tmp").unwrap();
    assert_eq!(empty - fs.journal_info().unwrap().bfree, 2);
    file.write_at(MIB - 1, b"xy").unwrap();
    let mut buf = [0; 4];
    assert_eq!(file.read_at(MIB - 2, &mut buf), Ok(4));
    assert_eq!(buf, [0x42, b'x', b'y', 0x42]);
    file.sync().unwrap();
    assert_eq!(body_bytes(&disk), 2 * SECTOR);
    assert!(disk.mount(true).root_inode().find("tmp").is_err());
    drop(file);
    fs.sync().unwrap();
    assert_eq!(fs.journal_info().unwrap().bfree, empty);
    assert!(!disk
        .state
        .lock()
        .unwrap()
        .io
        .iter()
        .any(|op| matches!(op, Io::Data(..))));
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn rename_replacement_drops_only_the_victim_and_truncation_releases_pages() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let victim = root
        .create("out", Create::root(FileType::File, 0o600))
        .unwrap();
    let new = root
        .create("part", Create::root(FileType::File, 0o600))
        .unwrap();
    root.link("keep", &new).unwrap();
    let chunk = vec![b'v'; MIB];
    victim.write_at(0, &chunk).unwrap();
    new.write_at(0, &chunk).unwrap();
    new.resize(0).unwrap();
    new.write_at(0, b"hello").unwrap();
    root.rename("part", &root, "out").unwrap();
    root.unlink("keep").unwrap();
    new.sync().unwrap();
    assert_eq!(body_bytes(&disk), 7 * SECTOR);
    assert_eq!(contents(&victim), chunk);
    let replay = disk.mount(true).root_inode();
    assert_eq!(contents(&replay.find("out").unwrap()), b"hello");
    assert!(replay.find("keep").is_err());
    assert!(replay.find("part").is_err());
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn pressure_stages_only_and_failed_drain_keeps_earlier_pages_retryable() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let file = root
        .create("stream", Create::root(FileType::File, 0o600))
        .unwrap();
    fs.sync().unwrap();
    disk.state.lock().unwrap().io.clear();
    for i in 0..8 {
        file.write_at(i * MIB, &vec![i as u8; MIB]).unwrap();
    }
    assert_eq!(body_bytes(&disk), 0);
    let before = fs.journal_info().unwrap().bfree;
    disk.state.lock().unwrap().fault = Fault::NoSpace;
    assert_eq!(file.write_at(8 * MIB, b"more"), Err(Errno::ENOSPC));
    assert_eq!(fs.journal_info().unwrap().bfree, before);
    assert_eq!(file.metadata().unwrap().size, 8 * MIB);
    {
        let mut state = disk.state.lock().unwrap();
        assert!(matches!(state.io.as_slice(), [Io::Log(_, MIB)]));
        state.io.clear();
        state.fault = Fault::None;
    }
    file.write_at(8 * MIB, b"more").unwrap();
    // Pressure only needs to make room for one unaligned write. Keep
    // the rest of the working set resident until the durability barrier.
    assert_eq!(body_bytes(&disk), 2 * (MIB + SECTOR));
    assert!(!disk.state.lock().unwrap().io.contains(&Io::Commit));
    assert_eq!(
        disk.mount(true)
            .root_inode()
            .find("stream")
            .unwrap()
            .metadata()
            .unwrap()
            .size,
        0
    );
    file.sync().unwrap();
    let data = contents(&disk.mount(true).root_inode().find("stream").unwrap());
    for i in 0..8 {
        assert!(data[i * MIB..(i + 1) * MIB].iter().all(|&b| b == i as u8));
    }
    assert_eq!(&data[8 * MIB..], b"more");
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn repeated_orphan_sync_skips_only_completed_publications() {
    use super::super::apfs::AppleFileSystemInode;
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let named = root
        .create("linked", Create::root(FileType::File, 0o600))
        .unwrap();
    let files: Vec<_> = (0..4)
        .map(|i| {
            let name = format!("temp-{i}");
            let f = root
                .create(&name, Create::root(FileType::File, 0o600))
                .unwrap();
            root.unlink(&name).unwrap();
            f
        })
        .collect();
    let node = files[0].downcast_ref::<AppleFileSystemInode>().unwrap();
    // Namespace changes still require publication, even through a descriptor
    // whose own file no longer has a directory entry.
    assert!(!node.sync_is_complete());
    files[0].sync().unwrap();
    assert!(node.sync_is_complete());
    let free = fs.journal_info().unwrap().bfree;
    disk.state.lock().unwrap().io.clear();
    let next = files[0].metadata().unwrap().atime.sec.max(0) + 1;
    let time = std::time::Duration::from_secs(next as u64);
    assert!(node.touch_unlinked(true, || Some(time)).is_none());
    assert!(node.touch_unlinked(false, || Some(time)).is_none());
    let meta = files[0].metadata().unwrap();
    assert_eq!(meta.mtime.sec, next);
    assert_eq!(meta.ctime.sec, meta.mtime.sec);
    assert_eq!(meta.atime.sec, meta.mtime.sec);
    let linked = named.downcast_ref::<AppleFileSystemInode>().unwrap();
    assert!(linked
        .touch_unlinked(true, || panic!("linked inode"))
        .is_some());
    std::thread::scope(|scope| {
        for (worker, f) in files.iter().enumerate() {
            scope.spawn(move || {
                let mut expected = vec![0; 65 * BLOCK];
                for i in 0..512 {
                    let start = (i * 79 % 512) * SECTOR;
                    let buf = [(i + worker) as u8; BLOCK];
                    assert_eq!(f.write_at(start, &buf), Ok(BLOCK));
                    expected[start..start + BLOCK].copy_from_slice(&buf);
                    f.sync().unwrap();
                }
                assert_eq!(contents(f), expected[..f.metadata().unwrap().size]);
            });
        }
    });
    assert!(disk.state.lock().unwrap().io.is_empty());
    assert_eq!(fs.journal_info().unwrap().bfree, free);
    // A dirty page on a different inode must invalidate the fast path.
    named.write_at(0, b"durable").unwrap();
    assert!(!node.sync_is_complete());
    files[1].sync().unwrap();
    assert!(node.sync_is_complete());
    let replay = disk.mount(true).root_inode();
    assert_eq!(contents(&replay.find("linked").unwrap()), b"durable");
    assert!(replay.find("temp-1").is_err());
    named.write_at(0, b"next").unwrap();
    disk.state.lock().unwrap().fault = Fault::NextFlush;
    assert_eq!(files[2].sync(), Err(Errno::EIO));
    assert!(!node.sync_is_complete());
    assert_eq!(files[3].sync(), Err(Errno::EIO));
}
