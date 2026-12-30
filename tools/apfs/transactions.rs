//! Transaction boundaries on the same mkapfs-backed device as checkpoint.rs.
use super::*;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251 + 1) as u8).collect()
}

fn check_file(file: &Arc<dyn INode>, expected: &[u8]) {
    let stat = file.metadata().unwrap();
    assert_eq!(stat.size, expected.len());
    assert_eq!(stat.blocks, expected.len().div_ceil(BLOCK));
    let actual = contents(file);
    let crc = crc::Crc::<u64>::new(&crc::CRC_64_XZ);
    assert_eq!(crc.checksum(&actual), crc.checksum(expected));
    assert!(actual == expected);
    assert_eq!(file.read_at(stat.size, &mut [0xff; BLOCK]), Ok(0));
}

fn overwrite(file: &Arc<dyn INode>, expected: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
    assert_eq!(file.write_at(offset, bytes), Ok(bytes.len()));
    let end = offset + bytes.len();
    expected.resize(expected.len().max(end), 0);
    expected[offset..end].copy_from_slice(bytes);
}

fn check_tail(disk: &Disk, size: usize) {
    // These tests rewrite the tail last. Inspect actual block padding,
    // which a normal read at EOF cannot observe.
    let end = disk
        .state
        .lock()
        .unwrap()
        .io
        .iter()
        .rev()
        .find_map(|op| match op {
            Io::Data(start, len) => Some(start + len),
            _ => None,
        })
        .unwrap();
    let mut tail = vec![0xff; BLOCK - size % BLOCK];
    disk.read_buf_at(end - tail.len(), &mut tail).unwrap();
    assert!(tail.iter().all(|&v| v == 0));
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn unaligned_overwrite_crosses_extent_and_log_boundaries() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let file = root.create("data", FileType::File, 0o600).unwrap();
    let mut expected = pattern(CHUNK);
    file.write_at(0, &expected).unwrap();
    // Force the next append into a different physical extent.
    let spacer = root.create("spacer", FileType::File, 0o600).unwrap();
    spacer.write_at(0, &[0x97; BLOCK]).unwrap();
    fs.sync().unwrap();
    overwrite(&file, &mut expected, CHUNK, &pattern(MIB));
    fs.sync().unwrap();
    let fs = disk.mount(true);
    let file = fs.root_inode().find("data").unwrap();
    check_file(&file, &expected);

    disk.state.lock().unwrap().io.clear();
    overwrite(&file, &mut expected, CHUNK - 13, &[0x4b; 47]);
    fs.sync().unwrap();
    let written: usize = disk
        .state
        .lock()
        .unwrap()
        .io
        .iter()
        .filter_map(|event| match event {
            Io::Data(_, n) => Some(*n),
            _ => None,
        })
        .sum();
    assert_eq!(written, 2 * BLOCK);
    check_file(
        &disk.mount(false).root_inode().find("data").unwrap(),
        &expected,
    );

    // Fifteen records fit. The next one crosses the batch target.
    for i in 0..16 {
        overwrite(
            &file,
            &mut expected,
            17 + i * CHUNK,
            &vec![0x80 + i as u8; CHUNK],
        );
    }
    for (offset, len) in [
        (4083, 256),
        (CHUNK - 13, 47),
        (15 * CHUNK - 5, 61),
        (MIB - 9, 99),
    ] {
        overwrite(&file, &mut expected, offset, &vec![0x4b; len]);
    }
    let old_len = expected.len();
    overwrite(&file, &mut expected, old_len - 19, &[0xac; 137]);
    check_file(&file, &expected);
    file.sync_data().unwrap();
    check_file(
        &disk.mount(true).root_inode().find("data").unwrap(),
        &expected,
    );
    fs.sync().unwrap();
    check_tail(&disk, expected.len());
    let root = disk.mount(false).root_inode();
    check_file(&root.find("data").unwrap(), &expected);
    check_file(&root.find("spacer").unwrap(), &[0x97; BLOCK]);
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn truncate_regrow_and_replay_do_not_resurrect_or_leak_blocks() {
    let disk = Disk::new();
    let fs = disk.mount(true);
    let file = fs
        .root_inode()
        .create("data", FileType::File, 0o600)
        .unwrap();
    fs.sync().unwrap();
    let empty = fs.info();
    let cut = 10 * 1024 + 37;
    for round in 0..6 {
        let mut expected = pattern(2 * CHUNK);
        file.write_at(0, &expected).unwrap();
        fs.sync().unwrap();
        let original = expected.clone();
        file.resize(cut).unwrap();
        expected.truncate(cut);
        if round % 2 == 0 {
            fs.sync().unwrap();
            check_tail(&disk, cut);
        }
        file.resize(CHUNK).unwrap();
        expected.resize(CHUNK, 0);
        overwrite(&file, &mut expected, CHUNK - 19, &[0xaa; 19]);
        check_file(&file, &expected);
        // Before publication the old NXSB must still own every source.
        let prior = disk.mount(false).root_inode().find("data").unwrap();
        check_file(
            &prior,
            if round % 2 == 0 {
                &original[..cut]
            } else {
                &original
            },
        );
        fs.sync().unwrap();
        check_file(
            &disk.mount(false).root_inode().find("data").unwrap(),
            &expected,
        );

        file.resize(0).unwrap();
        expected.clear();
        overwrite(&file, &mut expected, BLOCK + 11, &[0xc0 + round; 31]);
        check_file(&file, &expected);
        file.sync_all().unwrap();
        check_file(
            &disk.mount(true).root_inode().find("data").unwrap(),
            &expected,
        );

        let writes = disk.state.lock().unwrap().journal_writes;
        file.resize(2 * CHUNK).unwrap();
        overwrite(&file, &mut expected, CHUNK + 5, &[0xf1; 27]);
        overwrite(&file, &mut expected, 4083, &[0x37; 256]);
        file.resize(cut).unwrap();
        expected.truncate(cut);
        file.resize(CHUNK + 93).unwrap();
        expected.resize(CHUNK + 93, 0);
        overwrite(&file, &mut expected, CHUNK + 81, &[0xdd; 12]);
        assert_eq!(disk.state.lock().unwrap().journal_writes, writes);
        check_file(&file, &expected);
        file.sync_data().unwrap();
        check_file(
            &disk.mount(true).root_inode().find("data").unwrap(),
            &expected,
        );
        fs.sync().unwrap();
        let native = disk.mount(false);
        check_file(&native.root_inode().find("data").unwrap(), &expected);
        let blocks = expected.len().div_ceil(BLOCK);
        for info in [fs.info(), native.info()] {
            assert_eq!(info.bfree + blocks, empty.bfree);
            assert_eq!(info.bavail + blocks, empty.bavail);
        }
        file.resize(0).unwrap();
        fs.sync().unwrap();
        assert_eq!(fs.info().bfree, empty.bfree);
        assert_eq!(disk.mount(false).info().bavail, empty.bavail);
    }
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn sequential_64k_writes_and_fsync_share_one_durable_publication() {
    let disk = Disk::with_transfer_size(MIB);
    let fs = disk.mount(true);
    let file = fs
        .root_inode()
        .create("data", FileType::File, 0o600)
        .unwrap();
    let expected = pattern(MIB);
    let start = disk.end + 3 * SECTOR;
    let body = [Io::Log(start, MIB), Io::Log(start + MIB, 17 * SECTOR)];
    for (i, chunk) in expected.chunks_exact(CHUNK).enumerate() {
        assert_eq!(file.write_at(i * CHUNK, chunk), Ok(CHUNK));
        let state = disk.state.lock().unwrap();
        if i < 15 {
            assert!(state.io.is_empty());
        } else {
            assert_eq!(state.io, body);
        }
    }
    check_file(&file, &expected);
    assert!(matches!(
        disk.mount(true).root_inode().find("data"),
        Err(FsError::EntryNotFound)
    ));
    file.sync_all().unwrap();
    {
        let mut state = disk.state.lock().unwrap();
        assert_eq!(
            (state.journal_writes, state.flushes, state.publications),
            (3, 2, 0)
        );
        assert_eq!(state.io[..2], body);
        assert_eq!(state.io[2..], [Io::Flush, Io::Commit, Io::Flush]);
        state.io.clear();
    }
    check_file(
        &disk.mount(true).root_inode().find("data").unwrap(),
        &expected,
    );
    // conv=fsync publishes the journal. Filesystem sync separately publishes
    // the native checkpoint and only then resets the two journal headers.
    fs.sync().unwrap();
    {
        let state = disk.state.lock().unwrap();
        let io = &state.io;
        assert_eq!(io[0], Io::Data(disk.data_start, MIB));
        let barrier = io.iter().position(|op| *op == Io::Flush).unwrap();
        assert!(barrier > 1 && io[1..barrier].iter().all(|op| *op == Io::Metadata));
        assert_eq!(
            io[barrier..],
            [
                Io::Flush,
                Io::Publish,
                Io::Flush,
                Io::Commit,
                Io::Flush,
                Io::Commit,
                Io::Flush
            ]
        );
    }
    check_file(
        &disk.mount(false).root_inode().find("data").unwrap(),
        &expected,
    );

    // A short final batch is still pending until fsync. Both barriers
    // must have completed when the call returns, without an NXSB write.
    disk.state.lock().unwrap().io.clear();
    file.write_at(0, &expected[..CHUNK]).unwrap();
    assert!(disk.state.lock().unwrap().io.is_empty());
    file.sync_all().unwrap();
    assert_eq!(
        disk.state.lock().unwrap().io,
        [
            Io::Log(start, CHUNK + SECTOR),
            Io::Flush,
            Io::Commit,
            Io::Flush
        ]
    );
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn unpublished_appends_and_resizes_leave_the_old_file_and_log_cursor() {
    for (fault, resize) in [
        (Fault::ShortLog, None),
        (Fault::MissingCommit, None),
        (Fault::NoSpace, Some(10 * 1024 + 37)),
        (Fault::ShortLog, Some(MIB + 53)),
    ] {
        let disk = Disk::new();
        let fs = disk.mount(true);
        let file = fs
            .root_inode()
            .create("data", FileType::File, 0o600)
            .unwrap();
        let mut expected = pattern(MIB);
        file.write_at(0, &expected).unwrap();
        fs.sync().unwrap();
        let before = fs.info();
        if resize.is_some() {
            // Leave exactly one sector for the resize, re-writing identical
            // bytes so that the acknowledged prefix equals the baseline.
            file.write_at(0, &expected[..MIB - 2 * SECTOR]).unwrap();
        }
        {
            let mut state = disk.state.lock().unwrap();
            state.io.clear();
            state.fault = fault;
        }
        let result = match resize {
            Some(len) => file.resize(len),
            // A synchronous direct write must publish before mapping the
            // triggering data. Buffered publication failures are tested separately.
            None if fault == Fault::MissingCommit => file
                .as_any_ref()
                .downcast_ref::<crate::apfs::AppleFileSystemInode>()
                .unwrap()
                .write_direct_at(4083, &vec![0xe4; MIB])
                .map(|_| ()),
            None => file.write_at(4083, &vec![0xe4; MIB]).map(|_| ()),
        };
        assert_eq!(
            result,
            Err(if fault == Fault::NoSpace {
                FsError::NoDeviceSpace
            } else {
                FsError::DeviceError
            })
        );
        check_file(&file, &expected);
        assert_eq!(fs.info().bfree, before.bfree);
        let first = disk.end + 3 * SECTOR;
        {
            let mut state = disk.state.lock().unwrap();
            assert!(matches!(state.io[0], Io::Log(start, _) if start == first));
            assert_eq!(
                state.io.contains(&Io::Commit),
                fault == Fault::MissingCommit
            );
            state.io.clear();
            state.fault = Fault::None;
        }
        // Recovery must ignore even a complete frame without a valid header.
        let recovered = disk.mount(true);
        let file = recovered.root_inode().find("data").unwrap();
        check_file(&file, &expected);
        // ENOSPC during staging is unambiguous. The original mount may
        // also retry immediately with its acknowledged prefix intact.
        let recovered = if fault == Fault::NoSpace {
            fs
        } else {
            recovered
        };
        let file = recovered.root_inode().find("data").unwrap();
        overwrite(&file, &mut expected, 19, b"retry");
        file.sync_all().unwrap();
        let first_len = if fault == Fault::NoSpace { MIB } else { SECTOR };
        assert_eq!(disk.state.lock().unwrap().io[0], Io::Log(first, first_len));
        check_file(
            &disk.mount(true).root_inode().find("data").unwrap(),
            &expected,
        );
        recovered.sync().unwrap();
        assert_eq!(recovered.info().bavail, before.bavail);
        check_file(
            &disk.mount(false).root_inode().find("data").unwrap(),
            &expected,
        );
    }
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn failed_checkpoint_preserves_native_bytes_and_the_durable_journal() {
    for fault in [Fault::SecondData, Fault::Metadata] {
        let disk = Disk::new();
        let fs = disk.mount(true);
        let file = fs
            .root_inode()
            .create("data", FileType::File, 0o600)
            .unwrap();
        let old = pattern(3 * CHUNK + 71);
        file.write_at(0, &old).unwrap();
        fs.sync().unwrap();
        let before = fs.info();
        let mut expected = old.clone();
        overwrite(&file, &mut expected, 4083, &vec![0x5c; 2 * CHUNK]);
        file.sync_data().unwrap();
        {
            let mut state = disk.state.lock().unwrap();
            state.io.clear();
            state.fault = fault;
        }
        assert_eq!(fs.sync(), Err(FsError::DeviceError));
        // A successful fsync cannot be rolled back by later staging errors.
        check_file(&file, &expected);
        check_file(&disk.mount(false).root_inode().find("data").unwrap(), &old);
        let first = {
            let mut state = disk.state.lock().unwrap();
            assert_eq!(state.publications, 1);
            assert!(!state.io.contains(&Io::Publish));
            assert!(matches!(state.io[0], Io::Data(..)));
            assert_eq!(state.io.contains(&Io::Metadata), fault == Fault::Metadata);
            state.fault = Fault::None;
            std::mem::take(&mut state.io)[0]
        };
        let restored = disk.mount(true);
        let file = restored.root_inode().find("data").unwrap();
        check_file(&file, &expected);
        overwrite(&file, &mut expected, 4091, b"retry");
        restored.sync().unwrap();
        let state = disk.state.lock().unwrap();
        assert_eq!(
            state.io.iter().find(|op| matches!(op, Io::Data(..))),
            Some(&first)
        );
        assert_eq!(state.publications, 2);
        drop(state);
        let native = disk.mount(false);
        assert_eq!(native.info().bfree, before.bfree);
        check_file(&native.root_inode().find("data").unwrap(), &expected);
    }
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn concurrent_staged_writers_share_exactly_one_barrier_pair() {
    let disk = Disk::with_transfer_size(MIB);
    let fs = disk.mount(true);
    let root = fs.root_inode();
    let writers: Vec<_> = (0..4)
        .map(|i| {
            root.create(&format!("writer-{i}"), FileType::File, 0o600)
                .unwrap()
        })
        .collect();
    fs.sync().unwrap();
    disk.state.lock().unwrap().io.clear();
    let barrier = std::sync::Barrier::new(writers.len());
    std::thread::scope(|scope| {
        for (i, file) in writers.iter().enumerate() {
            let barrier = &barrier;
            scope.spawn(move || {
                let data = vec![i as u8 + 1; MIB];
                assert_eq!(file.write_at(0, &data), Ok(MIB));
                barrier.wait();
                file.sync_data().unwrap();
            });
        }
    });
    {
        let state = disk.state.lock().unwrap();
        assert_eq!(state.io.len(), 11);
        assert!(state.io[..8].iter().all(|op| matches!(op, Io::Log(..))));
        assert_eq!(state.io[8..], [Io::Flush, Io::Commit, Io::Flush]);
    }
    let replay = disk.mount(true).root_inode();
    for i in 0..writers.len() {
        check_file(
            &replay.find(&format!("writer-{i}")).unwrap(),
            &vec![i as u8 + 1; MIB],
        );
    }
}

#[test]
#[ignore = "requires a fresh mkapfs image"]
fn failed_publication_after_staging_keeps_acknowledged_bytes_and_recovers_baseline() {
    for fault in [Fault::NextFlush, Fault::MissingCommit] {
        let disk = Disk::with_transfer_size(MIB);
        let fs = disk.mount(true);
        let file = fs
            .root_inode()
            .create("staged", FileType::File, 0o600)
            .unwrap();
        let old = pattern(CHUNK + 17);
        file.write_at(0, &old).unwrap();
        file.sync_all().unwrap();
        disk.state.lock().unwrap().io.clear();
        let new = vec![0x9a; MIB];
        assert_eq!(file.write_at(0, &new), Ok(MIB));
        check_file(&file, &new);
        check_file(&disk.mount(true).root_inode().find("staged").unwrap(), &old);
        disk.state.lock().unwrap().fault = fault;
        assert_eq!(file.sync_data(), Err(FsError::DeviceError));
        check_file(&file, &new);
        assert_eq!(file.write_at(0, b"blocked"), Err(FsError::DeviceError));
        {
            let mut state = disk.state.lock().unwrap();
            assert_eq!(
                state
                    .io
                    .iter()
                    .filter(|op| matches!(op, Io::Log(..)))
                    .count(),
                2
            );
            assert_eq!(
                state.io.contains(&Io::Commit),
                fault == Fault::MissingCommit
            );
            state.fault = Fault::None;
        }
        let recovered = disk.mount(true).root_inode().find("staged").unwrap();
        check_file(&recovered, &old);
        let mut expected = old;
        overwrite(&recovered, &mut expected, 4083, b"ok");
        recovered.sync_data().unwrap();
        check_file(
            &disk.mount(true).root_inode().find("staged").unwrap(),
            &expected,
        );
    }
}
