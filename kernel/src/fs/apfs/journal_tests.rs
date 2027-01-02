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

impl Journal {
    fn append_sync(
        &mut self,
        dev: &dyn Device,
        op: u8,
        id: u64,
        arg: u64,
        payload: &[u8],
    ) -> KResult<()> {
        self.append(dev, Record::new(op, id, arg, payload)?)?;
        self.flush(dev)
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
    fn write_gather_at(
        &self,
        offset: usize,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> KResult<usize> {
        // Model the smallest DMA buffer. Split producer calls at a prime
        // length too, so some stop inside a header or its padding.
        const LIMIT: usize = 64 << 10;
        let mut dma = vec![0xa5; len.min(LIMIT)];
        for i in (0..len).step_by(LIMIT) {
            let chunk = &mut dma[..(len - i).min(LIMIT)];
            for part in chunk.chunks_mut(509) {
                fill(part);
            }
            let written = self.write_buf_at(offset + i, chunk)?;
            if written != chunk.len() {
                return Ok(i + written);
            }
        }
        Ok(len)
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
    log.append_sync(&disk, WRITE, 33, 2, &payload).unwrap();
    assert_eq!(disk.0.read().flushes, 2);
    disk.0.write().fail_sync = 3;
    assert_eq!(
        log.append_sync(&disk, WRITE, 33, 2, b"unpublished"),
        Err(Errno::EIO)
    );
    assert_eq!(
        log.append_sync(&disk, WRITE, 33, 2, b"retry"),
        Err(Errno::EIO)
    );
    assert_eq!(disk.0.read().writes, 3);
    assert_eq!(disk.records().unwrap(), vec![payload]);
}

#[test]
fn torn_first_commit_can_retry() {
    let disk = TestDisk::new();
    disk.0.write().fail_write = 2;
    assert_eq!(
        disk.open().append_sync(&disk, WRITE, 33, 2, b"incomplete"),
        Err(Errno::EIO)
    );
    assert!(disk.records().unwrap().is_empty());
    disk.open()
        .append_sync(&disk, WRITE, 33, 2, b"new")
        .unwrap();
    assert_eq!(disk.records().unwrap(), vec![b"new"]);
}

#[test]
fn torn_record_or_commit_preserves_previous_head() {
    for failure in [5, 6] {
        let disk = TestDisk::new();
        let mut log = disk.open();
        for data in [b"one", b"two"] {
            log.append_sync(&disk, WRITE, 33, 2, data).unwrap();
        }
        disk.0.write().fail_write = failure;
        assert_eq!(
            log.append_sync(&disk, WRITE, 33, 2, b"three"),
            Err(Errno::EIO)
        );
        assert_eq!(disk.records().unwrap(), vec![b"one", b"two"]);
        disk.open()
            .append_sync(&disk, WRITE, 33, 2, b"new")
            .unwrap();
        assert_eq!(disk.records().unwrap(), vec![b"one", b"two", b"new"]);
    }
}

#[test]
fn rejects_damaged_data_or_headers() {
    let disk = TestDisk::new();
    disk.open()
        .append_sync(&disk, WRITE, 33, 2, b"good")
        .unwrap();
    disk.0.write().bytes[BASE + START + HEADER] ^= 1;
    assert_eq!(disk.records(), Err(Errno::EIO));
    disk.0.write().bytes[BASE] ^= 1;
    disk.0.write().bytes[BASE + SECTOR] ^= 1;
    assert!(matches!(Journal::open(&disk, SECTOR, 0), Err(Errno::EIO)));
}

#[test]
fn usage_counts_reserved_sectors_until_checkpoint() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    let empty = log.info();
    assert_eq!((empty.bsize, empty.frsize), (SECTOR, SECTOR));
    assert_eq!(empty.blocks * SECTOR, JOURNAL_SIZE - START);
    assert_eq!(empty.bavail, empty.blocks);
    // One byte beyond a sector-sized record consumes the next sector too.
    let data = [42; SECTOR - HEADER + 1];
    log.append(&disk, Record::new(WRITE, 33, 2, &data).unwrap())
        .unwrap();
    let pending = log.info();
    assert_eq!(pending.bfree, empty.blocks - 2);
    assert_eq!(pending.bavail, pending.bfree);
    assert_eq!(disk.0.read().writes, 0);
    assert_eq!(disk.0.read().flushes, 0);
    assert_eq!(disk.open().info().bfree, empty.blocks);
    log.flush(&disk).unwrap();
    assert_eq!(log.info().bfree, pending.bfree);
    let mut recovered = disk.open();
    assert_eq!(recovered.info().bfree, pending.bfree);
    recovered.checkpointed(&disk, 2).unwrap();
    assert_eq!(recovered.info().bavail, empty.blocks);
}

#[test]
fn full_log_never_wraps() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    log.end = JOURNAL_SIZE;
    assert_eq!((log.info().bfree, log.info().bavail), (0, 0));
    assert_eq!(
        log.append_sync(&disk, WRITE, 33, 2, b"data"),
        Err(Errno::ENOSPC)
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
        log.append_sync(&disk, WRITE, 33, 2, &[42; 700]).unwrap();
        log.append_sync(&disk, WRITE, 33, 2, b"old").unwrap();
        assert!(log.dirty());
        assert_eq!(disk.records().unwrap().len(), 2);
        if fault != 0 {
            if fault <= 2 {
                disk.0.write().fail_write = 4 + fault;
            } else {
                disk.0.write().fail_sync = 2 + fault;
            }
            assert_eq!(log.checkpointed(&disk, 2), Err(Errno::EIO));
            assert_eq!(log.phase, Phase::Failed);
        }
        let mut fresh = Journal::open(&disk, SECTOR, 2).unwrap().unwrap();
        assert!(!fresh.dirty());
        fresh.append_sync(&disk, WRITE, 33, 2, b"new").unwrap();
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
    log.append_sync(&disk, WRITE, 33, 2, b"payload").unwrap();
    log.end = START + (128 << 20) - SECTOR;
    assert_eq!(log.pressure(), Pressure::Normal);
    log.end += SECTOR;
    assert_eq!(log.pressure(), Pressure::Background);
    log.end = START + JOURNAL_SIZE / 2;
    assert_eq!(log.pressure(), Pressure::Urgent);
    log.end = JOURNAL_SIZE;
    assert_eq!(log.pressure(), Pressure::Throttle);
    log.checkpointed(&disk, 2).unwrap();
    assert_eq!(log.pressure(), Pressure::Normal);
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
    reopened.append_sync(&disk, WRITE, 33, 2, b"next").unwrap();
    assert!(reopened.dirty());
    reopened.checkpointed(&disk, 3).unwrap();
    assert!(!Journal::open(&disk, SECTOR, 3).unwrap().unwrap().dirty());
}

#[test]
fn grouped_records_share_a_single_commit_and_survive_torn_tail() {
    for (fail_write, fail_sync) in [(0, 0), (3, 0), (4, 0), (0, 3), (0, 4)] {
        let disk = TestDisk::new();
        let mut log = disk.open();
        log.append_sync(&disk, WRITE, 33, 2, b"old").unwrap();
        for data in [b"one", b"two"] {
            log.append(&disk, Record::new(WRITE, 33, 2, data).unwrap())
                .unwrap();
        }
        assert_eq!(disk.0.read().writes, 2);
        assert_eq!(disk.records().unwrap(), vec![b"old"]);
        assert!(log.checkpointed(&disk, 2).is_err());
        disk.0.write().fail_write = fail_write;
        disk.0.write().fail_sync = fail_sync;
        if fail_write == 0 && fail_sync == 0 {
            log.flush(&disk).unwrap();
            log.flush(&disk).unwrap();
            assert_eq!(disk.0.read().writes, 4);
            assert_eq!(disk.0.read().flushes, 4);
        } else {
            assert_eq!(log.flush(&disk), Err(Errno::EIO));
            assert_eq!(log.flush(&disk), Err(Errno::EIO));
            assert_eq!(log.phase, Phase::Failed);
        }
        // A failed final barrier may have published both new records.
        let mut expected = vec![b"old"];
        if fail_write == 0 && fail_sync != 3 {
            expected.extend([b"one", b"two"]);
        }
        assert_eq!(disk.records().unwrap(), expected);
    }
}

#[test]
fn direct_records_share_the_existing_format_and_publication_barrier() {
    let old = Crc::<u32>::new(&CRC_32_ISO_HDLC);
    for fault in [0, 4, 5, 6] {
        let disk = TestDisk::new();
        let mut log = disk.open();
        log.append_sync(&disk, WRITE, 33, 2, b"old").unwrap();
        log.append(&disk, Record::new(WRITE, 33, 2, b"pending").unwrap())
            .unwrap();
        let mut records = [
            Record::new(WRITE, 33, 2, b"head").unwrap(),
            Record::new(WRITE, 33, 2, &[0x5a; 766]).unwrap(),
        ];
        disk.0.write().fail_write = fault;
        let result = log.flush_with(&disk, &mut records);
        for record in &records {
            let bytes = record.parts().concat();
            assert_eq!(bytes[..4], old.checksum(&bytes[4..]).to_le_bytes());
        }
        if fault == 0 {
            assert!(result.is_ok());
            assert_eq!(disk.0.read().flushes, 4);
            assert_eq!(
                disk.records().unwrap(),
                vec![
                    b"old".to_vec(),
                    b"pending".to_vec(),
                    b"head".to_vec(),
                    vec![0x5a; 766]
                ]
            );
        } else {
            assert_eq!(result, Err(Errno::EIO));
            assert_eq!(log.phase, Phase::Failed);
            assert_eq!(disk.records().unwrap(), vec![b"old"]);
        }
    }
}

#[test]
fn fragmented_record_crc_matches_the_original_format() {
    let old = Crc::<u32>::new(&CRC_32_ISO_HDLC);
    // Mix runs of identical nonzero blocks, single-byte perturbations and
    // unrelated blocks. Check both ends of each comparison and the tail.
    let mut bytes: Vec<u8> = (0..SECTOR).map(|i| (i * 73 + i / 7) as u8).collect();
    bytes = bytes.repeat(10);
    for i in [2 * SECTOR, 4 * SECTOR - 1, 7 * SECTOR + 71] {
        bytes[i] ^= 1;
    }
    for i in 8 * SECTOR..bytes.len() {
        bytes[i] = (i.wrapping_mul(0xcafebabe) >> 21) as u8;
    }
    for len in (0..32)
        .chain(SECTOR - HEADER - 2..=SECTOR - HEADER + 2)
        .chain(SECTOR - 1..=SECTOR + 1)
        .chain((2 * SECTOR..=bytes.len()).step_by(61))
        .chain([bytes.len()])
    {
        let mut record = Record::new(WRITE, 33, 17, &bytes[..len]).unwrap();
        for pos in [START, JOURNAL_SIZE - record.len()] {
            record.finalize(pos);
            let frame = record.parts().concat();
            assert_eq!(frame.len(), (HEADER + len).next_multiple_of(SECTOR));
            assert_eq!(word(&frame, 32), pos as u64);
            assert_eq!(&frame[HEADER..HEADER + len], &bytes[..len]);
            assert!(frame[HEADER + len..].iter().all(|&b| b == 0));
            assert_eq!(
                frame[..4],
                old.checksum(&frame[4..]).to_le_bytes(),
                "len={len}"
            );
        }
    }
}

#[test]
fn gathered_payloads_survive_split_transfers_and_short_writes() {
    for fail in [0, 2] {
        let disk = TestDisk::new();
        let mut log = disk.open();
        let data: Vec<Vec<u8>> = [0, SECTOR - HEADER, 65536, 65555, 4083]
            .into_iter()
            .map(|n| (0..n).map(|i| (i * 151 + i / 13) as u8).collect())
            .collect();
        for payload in &data {
            let record = Record::new(WRITE, 33, 2, payload).unwrap();
            let ptr = record.payload.as_ptr();
            let offset = log.append(&disk, record).unwrap();
            let pending = log.pending.last().unwrap();
            assert_eq!(pending.payload.as_ptr(), ptr);
            assert_eq!(offset, BASE + pending.pos() + HEADER);
        }
        let end = log.end;
        {
            let mut state = disk.0.write();
            state.bytes.resize(BASE + end, 0xaa);
            state.fail_write = fail;
        }
        if fail == 0 {
            log.flush(&disk).unwrap();
            assert!(log.pending.is_empty());
            assert_eq!(disk.records().unwrap(), data);
            let state = disk.0.read();
            assert_eq!((state.writes, state.flushes), (4, 2));
        } else {
            assert_eq!(log.flush(&disk), Err(Errno::EIO));
            assert_eq!(log.end, end);
            assert_eq!(log.pending.len(), data.len());
            assert_eq!(disk.0.read().flushes, 0);
            assert!(disk.records().unwrap().is_empty());
        }
    }
}

#[test]
fn staged_only_batches_require_both_barriers_before_retirement() {
    for barrier in 0..=2 {
        let disk = TestDisk::new();
        disk.0.write().bytes.resize(BASE + START + 2 * BATCH, 0);
        let mut log = disk.open();
        let mut expected = Vec::new();
        for byte in [0x25, 0x73] {
            let payload = vec![byte; BATCH - HEADER];
            log.append(&disk, Record::new(WRITE, 33, 2, &payload).unwrap())
                .unwrap();
            expected.push(payload);
            assert_eq!(log.phase, Phase::Staged);
            let info = log.info();
            assert_eq!((info.blocks - info.bfree) * SECTOR, expected.len() * BATCH);
            assert!(log.pending.is_empty());
            assert!(disk.records().unwrap().is_empty());
            assert!(log.checkpointed(&disk, 2).is_err());
        }
        assert_eq!(disk.0.read().flushes, 0);
        let writes = disk.0.read().writes;
        disk.0.write().fail_sync = barrier;
        let result = log.flush(&disk);
        if barrier == 0 {
            result.unwrap();
            assert_eq!(log.phase, Phase::Published);
            log.flush(&disk).unwrap();
        } else {
            assert_eq!(result, Err(Errno::EIO));
            assert_eq!(log.phase, Phase::Failed);
            assert_eq!(log.info().bavail, 0);
            assert!(log.flush(&disk).is_err());
            assert!(log.checkpointed(&disk, 2).is_err());
        }
        assert_eq!(disk.0.read().writes, writes + usize::from(barrier != 1));
        assert_eq!(disk.0.read().flushes, if barrier == 1 { 1 } else { 2 });
        // This disk stores the header before returning a failed final
        // barrier. Recovery must accept that complete publication.
        let replay = disk.records().unwrap();
        if barrier == 1 {
            assert!(replay.is_empty());
        } else {
            assert!(replay == expected);
        }
    }
}

fn values(disk: &TestDisk, xid: u64) -> Vec<Vec<u8>> {
    let journal = Journal::open(disk, SECTOR, xid).unwrap().unwrap();
    let mut records = Vec::new();
    journal
        .replay(disk, |_, _, _, _, data| {
            records.push(data.to_vec());
            Ok(())
        })
        .unwrap();
    records
}

#[test]
fn prepared_header_selects_a_complete_log_or_just_its_tail() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    log.append_sync(&disk, WRITE, 33, 0, b"before").unwrap();
    let cut = log.cursor();
    log.append_sync(&disk, WRITE, 33, 0, b"after").unwrap();
    let suffix = log.prepare(&disk, cut, 2).unwrap();
    assert_eq!(
        values(&disk, 0),
        vec![b"before".to_vec(), b"after".to_vec()]
    );
    assert_eq!(values(&disk, 2), vec![b"after"]);
    log.switch(&suffix);
    log.checkpointed(&disk, 2).unwrap();
    log.append_sync(&disk, WRITE, 33, 0, b"third").unwrap();
    let cut = log.cursor();
    log.append_sync(&disk, WRITE, 33, 0, b"fourth").unwrap();
    let suffix = log.prepare(&disk, cut, 3).unwrap();
    assert_eq!(
        values(&disk, 2),
        vec![b"after".to_vec(), b"third".to_vec(), b"fourth".to_vec()]
    );
    assert_eq!(values(&disk, 3), vec![b"fourth"]);
    log.switch(&suffix);
    log.checkpointed(&disk, 3).unwrap();
    let empty = log.prepare(&disk, log.cursor(), 4).unwrap();
    log.switch(&empty);
    log.checkpointed(&disk, 4).unwrap();
    assert!(values(&disk, 4).is_empty());
    assert_eq!(log.remaining(), JOURNAL_SIZE - START);
}

#[test]
fn interrupted_prepare_is_not_replayed_after_a_later_empty_cut() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    log.append_sync(&disk, WRITE, 33, 0, b"before").unwrap();
    let cut = log.cursor();
    log.append_sync(&disk, WRITE, 33, 0, b"after").unwrap();
    log.prepare(&disk, cut, 2).unwrap();
    // Crash before the NXSB write, then retry including all records.
    let mut retry = disk.open();
    let empty = retry.prepare(&disk, retry.cursor(), 2).unwrap();
    assert!(empty.is_empty());
    assert_eq!(values(&disk, 0).len(), 2);
    assert!(values(&disk, 2).is_empty());
}

#[test]
fn torn_split_header_keeps_the_other_durable_generation() {
    for fail in 0..3 {
        let disk = TestDisk::new();
        let mut log = disk.open();
        log.append_sync(&disk, WRITE, 33, 0, b"one").unwrap();
        let cut = log.cursor();
        log.append_sync(&disk, WRITE, 33, 0, b"two").unwrap();
        let before = disk.0.read().writes;
        disk.0.write().fail_write = before + 1 + fail;
        let suffix = log.prepare(&disk, cut, 2);
        if fail == 0 {
            assert!(suffix.is_err());
            assert_eq!(values(&disk, 0), vec![b"one", b"two"]);
        } else {
            log.switch(&suffix.unwrap());
            assert!(log.checkpointed(&disk, 2).is_err());
            assert_eq!(values(&disk, 2), vec![b"two"]);
        }
        assert_eq!(log.phase, Phase::Failed);
    }
}

#[test]
fn split_window_excludes_the_pinned_suffix_on_either_side() {
    assert_eq!(window(&(START..START)), START..JOURNAL_SIZE);
    let cut = JOURNAL_SIZE * 3 / 4;
    assert_eq!(window(&(cut..JOURNAL_SIZE)), START..cut);
    assert_eq!(window(&(START..cut / 2)), cut / 2..JOURNAL_SIZE);
}

#[test]
fn create_and_owner_are_reserved_and_replayed_together() {
    let disk = TestDisk::new();
    let mut log = disk.open();
    let attrs = attributes(123, 456, 90, 100, 80);
    let pair = || {
        [
            Record::new(CREATE, 2, 0o640, b"file").unwrap(),
            Record::new(FILE_ATTR, 30, 0o640, &attrs).unwrap(),
        ]
    };
    log.end = JOURNAL_SIZE - SECTOR;
    assert_eq!(log.append_batch(&disk, pair()), Err(Errno::ENOSPC));
    assert_eq!(log.end, JOURNAL_SIZE - SECTOR);
    assert!(log.pending.is_empty());
    assert_eq!(disk.0.read().writes, 0);
    let mut log = disk.open();
    log.append_batch(&disk, pair()).unwrap();
    log.flush(&disk).unwrap();
    let mut records = Vec::new();
    disk.open()
        .replay(&disk, |op, id, arg, _, data| {
            records.push((op, id, arg, data.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        records,
        [
            (CREATE, 2, 0o640, b"file".to_vec()),
            (FILE_ATTR, 30, 0o640, attrs.to_vec())
        ]
    );
}

#[test]
fn replay_restores_logged_time_even_when_the_boot_clock_is_later() {
    let mut inode = super::super::JInodeVal::new(2, 30, 500, 0, 0, 0, 0o600);
    let data = attributes(12, 19, 99, 100, 81);
    restore_attributes(&mut inode, 0o640, &data[..24]);
    let owner = (inode.owner, inode.group, inode.mode);
    let times = (inode.mod_time, inode.change_time, inode.access_time);
    assert_eq!(owner, (12, 19, 0o640));
    assert_eq!(times, (99, 100, 500));
    restore_attributes(&mut inode, 0o640, &data);
    let atime = inode.access_time;
    assert_eq!(atime, 81);
}
