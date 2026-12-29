use super::*;
use alloc::vec::Vec;
use spin::RwLock;

const BASE: usize = 4 * SECTOR;

struct TestDisk(RwLock<State>);

struct State {
    bytes: Vec<u8>,
    writes: usize,
    flushes: usize,
    fail_write: usize,
    fail_sync: usize,
}

impl TestDisk {
    fn new() -> Self {
        let mut bytes = vec![0; 16 * SECTOR];
        bytes[BASE - SECTOR..BASE - SECTOR + 8].copy_from_slice(b"NEOLOG01");
        Self(RwLock::new(State {
            bytes,
            writes: 0,
            flushes: 0,
            fail_write: 0,
            fail_sync: 0,
        }))
    }

    fn open(&self) -> Journal {
        Journal::open(self, SECTOR, 0).unwrap().unwrap()
    }

    fn records(&self) -> KResult<Vec<Vec<u8>>> {
        let mut data = Vec::new();
        self.open().replay(self, |op, id, arg, _, payload| {
            assert_eq!((op, id, arg), (WRITE, 33, 2));
            data.push(payload.to_vec());
            Ok(())
        })?;
        Ok(data)
    }
}

impl Device for TestDisk {
    fn capacity(&self) -> Option<usize> {
        Some(BASE + JOURNAL_SIZE)
    }
    fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        buf.copy_from_slice(&self.0.read().bytes[offset..offset + buf.len()]);
        Ok(buf.len())
    }
    fn write_buf_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        assert!(offset >= BASE && offset % SECTOR == 0 && buf.len() % SECTOR == 0);
        let mut state = self.0.write();
        state.writes += 1;
        // A short write leaves a torn header or incomplete record.
        let n = if state.writes == state.fail_write {
            12
        } else {
            buf.len()
        };
        state.bytes[offset..offset + n].copy_from_slice(&buf[..n]);
        Ok(n)
    }
    fn sync(&self) -> KResult<()> {
        let mut state = self.0.write();
        state.flushes += 1;
        if state.flushes == state.fail_sync {
            return Err(Errno::EIO);
        }
        Ok(())
    }
}

#[test]
fn replay_committed_data_only() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    let payload = vec![1; SECTOR + 7];
    log.append(&disk, WRITE, 33, 2, &payload).unwrap();
    assert_eq!(disk.0.read().flushes, 2);
    disk.0.write().fail_sync = 3;
    assert_eq!(
        log.append(&disk, WRITE, 33, 2, b"unpublished"),
        Err(FsError::DeviceError)
    );
    assert_eq!(
        log.append(&disk, WRITE, 33, 2, b"retry"),
        Err(FsError::DeviceError)
    );
    assert_eq!(disk.0.read().writes, 3);
    assert_eq!(disk.records().unwrap(), vec![payload]);
}

#[test]
fn torn_first_commit_can_retry() {
    let disk = TestDisk::new();
    disk.0.write().fail_write = 2;
    assert_eq!(
        disk.open().append(&disk, WRITE, 33, 2, b"incomplete"),
        Err(FsError::DeviceError)
    );
    assert!(disk.records().unwrap().is_empty());
    disk.open().append(&disk, WRITE, 33, 2, b"new").unwrap();
    assert_eq!(disk.records().unwrap(), vec![b"new"]);
}

#[test]
fn torn_record_or_commit_preserves_previous_head() {
    for failure in [5, 6] {
        let disk = TestDisk::new();
        let mut log = disk.open();
        for data in [b"one", b"two"] {
            log.append(&disk, WRITE, 33, 2, data).unwrap();
        }
        disk.0.write().fail_write = failure;
        assert_eq!(
            log.append(&disk, WRITE, 33, 2, b"three"),
            Err(FsError::DeviceError)
        );
        assert_eq!(disk.records().unwrap(), vec![b"one", b"two"]);
        disk.open().append(&disk, WRITE, 33, 2, b"new").unwrap();
        assert_eq!(disk.records().unwrap(), vec![b"one", b"two", b"new"]);
    }
}

#[test]
fn rejects_damaged_data_or_headers() {
    let disk = TestDisk::new();
    disk.open().append(&disk, WRITE, 33, 2, b"good").unwrap();
    disk.0.write().bytes[BASE + START + HEADER] ^= 1;
    assert_eq!(disk.records(), Err(Errno::EIO));
    disk.0.write().bytes[BASE] ^= 1;
    disk.0.write().bytes[BASE + SECTOR] ^= 1;
    assert!(matches!(Journal::open(&disk, SECTOR, 0), Err(Errno::EIO)));
}

#[test]
fn full_log_never_wraps() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    log.end = JOURNAL_SIZE;
    assert_eq!(
        log.append(&disk, WRITE, 33, 2, b"data"),
        Err(FsError::NoDeviceSpace)
    );
    assert_eq!(disk.0.read().writes, 0);
}

#[test]
fn requires_reserved_region_or_exact_legacy_layout() {
    let disk = TestDisk::new();
    disk.0.write().bytes.fill(0);
    assert!(Journal::open(&disk, SECTOR, 0).unwrap().is_none());
    disk.0.write().bytes[SECTOR..SECTOR + 8].copy_from_slice(b"NEOTAR01");
    assert!(Journal::open(&disk, SECTOR, 0).unwrap().is_none());
    disk.0.write().bytes[SECTOR + 8..SECTOR + 16]
        .copy_from_slice(&(2 * SECTOR as u64).to_le_bytes());
    assert!(Journal::open(&disk, SECTOR, 0).unwrap().is_none());
    disk.0.write().bytes[SECTOR * 2 + 257..SECTOR * 2 + 262].copy_from_slice(b"ustar");
    assert!(Journal::open(&disk, SECTOR, 0).unwrap().is_some());
    assert_eq!(disk.0.read().writes, 0);
}

#[test]
fn native_generation_wins_even_if_reset_is_interrupted() {
    // Crash before publishing the native commit, after it, and during
    // either of the two subsequent header writes or barriers.
    for fault in 0..=4 {
        let disk = TestDisk::new();
        let mut log = disk.open();
        log.append(&disk, WRITE, 33, 2, &[42; 700]).unwrap();
        log.append(&disk, WRITE, 33, 2, b"old").unwrap();
        assert!(log.dirty());
        assert_eq!(disk.records().unwrap().len(), 2);
        if fault != 0 {
            if fault <= 2 {
                disk.0.write().fail_write = 4 + fault;
            } else {
                disk.0.write().fail_sync = 2 + fault;
            }
            assert_eq!(log.checkpointed(&disk, 2), Err(FsError::DeviceError));
            assert!(log.failed);
        }
        let mut fresh = Journal::open(&disk, SECTOR, 2).unwrap().unwrap();
        assert!(!fresh.dirty());
        fresh.append(&disk, WRITE, 33, 2, b"new").unwrap();
        assert_eq!(fresh.end, START + SECTOR);
        let reopened = Journal::open(&disk, SECTOR, 2).unwrap().unwrap();
        let mut seen = 0;
        reopened
            .replay(&disk, |_, _, _, pos, bytes| {
                assert_eq!(pos, BASE + START + HEADER);
                assert_eq!(bytes, b"new");
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 1);
        assert!(matches!(Journal::open(&disk, SECTOR, 0), Err(Errno::EIO)));
    }
}

#[test]
fn checkpoint_reuses_space_without_erasing_the_tail() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    log.append(&disk, WRITE, 33, 2, b"payload").unwrap();
    log.end = JOURNAL_SIZE * 3 / 4 - SECTOR;
    assert!(!log.needs_checkpoint());
    log.end += SECTOR;
    assert!(log.needs_checkpoint());
    log.end = JOURNAL_SIZE;
    assert!(log.needs_checkpoint());
    log.checkpointed(&disk, 2).unwrap();
    assert!(!log.needs_checkpoint());
    assert_eq!(disk.0.read().writes, 4);
    assert_eq!(disk.0.read().flushes, 4);
    assert_eq!(
        &disk.0.read().bytes[BASE + START + HEADER..BASE + START + HEADER + 7],
        b"payload"
    );
    let mut reopened = Journal::open(&disk, SECTOR, 2).unwrap().unwrap();
    assert_eq!(reopened.end, START);
    assert!(reopened.checkpointed(&disk, 2).is_err());
    assert_eq!(disk.0.read().writes, 4);
    reopened.append(&disk, WRITE, 33, 2, b"next").unwrap();
    assert!(reopened.dirty());
    reopened.checkpointed(&disk, 3).unwrap();
    assert!(!Journal::open(&disk, SECTOR, 3).unwrap().unwrap().dirty());
}
