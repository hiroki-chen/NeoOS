use super::*;

fn disk(offset: usize, buf: &mut [u8]) -> Result<()> {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((offset + i) % 251) as u8;
    }
    Ok(())
}

fn file() -> FileData {
    FileData::new(
        2 * BLOCK_SIZE + 3,
        vec![
            Extent {
                logical: 0,
                physical_block: 10,
                len: BLOCK_SIZE,
            },
            Extent {
                logical: BLOCK_SIZE,
                physical_block: 3,
                len: 2 * BLOCK_SIZE,
            },
        ],
    )
    .unwrap()
}

#[test]
fn only_full_unchanged_base_pages_are_shareable() {
    let mut f = file();
    assert_eq!(f.clean_block(0), Some(10 * BLOCK_SIZE));
    assert_eq!(f.clean_block(BLOCK_SIZE), Some(3 * BLOCK_SIZE));
    assert_eq!(f.clean_block(1), None);
    assert_eq!(f.clean_block(2 * BLOCK_SIZE), None);
    f.write_at(9, b"A", disk).unwrap();
    assert_eq!(f.clean_block(0), None);
    f.map_range(BLOCK_SIZE + 127, 4 * BLOCK_SIZE, 1).unwrap();
    assert_eq!(f.clean_block(BLOCK_SIZE), None);
    let mut f = file();
    f.resize(BLOCK_SIZE + 1);
    f.resize(3 * BLOCK_SIZE);
    assert_eq!(f.clean_block(BLOCK_SIZE), None);
    assert_eq!(f.clean_block(0), Some(10 * BLOCK_SIZE));
}

#[test]
fn only_the_named_live_fork_charges_space() {
    let usage = Arc::new(LinkedBlocks::default());
    let mut f = file();
    usage.replace(0, f.native_blocks());
    f.attach(usage.clone(), f.native_blocks());
    f.freeze().resize(0);
    assert_eq!(usage.total(), 3);
    assert_eq!(f.write_at(8 * BLOCK_SIZE, &[], disk), Ok(0));
    assert_eq!(usage.total(), 3);
    f.resize(0);
    assert_eq!(usage.total(), 0);
    f.map_range(2 * BLOCK_SIZE, 0, 1).unwrap();
    assert_eq!(usage.total(), 3);
    f.unlink();
    f.write_at(5 * BLOCK_SIZE, b"x", disk).unwrap();
    f.resize(0);
    assert_eq!(usage.total(), 0);
}

#[test]
fn fragmented_unaligned_and_eof() {
    let f = file();
    let mut buf = [0xaa; 9];
    assert_eq!(f.read_at(BLOCK_SIZE - 3, &mut buf, disk), Ok(9));
    let mut expected = [0; 9];
    disk(11 * BLOCK_SIZE - 3, &mut expected[..3]).unwrap();
    disk(3 * BLOCK_SIZE, &mut expected[3..]).unwrap();
    assert_eq!(buf, expected);
    buf.fill(0xaa);
    assert_eq!(f.read_at(2 * BLOCK_SIZE + 1, &mut buf, disk), Ok(2));
    assert_eq!(&buf[2..], &[0xaa; 7]);
    assert_eq!(f.read_at(f.size, &mut buf, disk), Ok(0));
    assert_eq!(f.read_at(usize::MAX, &mut buf, disk), Ok(0));
}

#[test]
fn partial_overwrite_preserves_neighbours_and_handles_holes() {
    let mut f = file();
    let mut expected = [0; 17];
    f.read_at(BLOCK_SIZE - 4, &mut expected, disk).unwrap();
    expected[2..8].copy_from_slice(b"NEO-OS");
    assert_eq!(f.write_at(BLOCK_SIZE - 2, b"NEO-OS", disk), Ok(6));
    let mut buf = [0; 17];
    f.read_at(BLOCK_SIZE - 4, &mut buf, |_, _| panic!())
        .unwrap();
    assert_eq!(buf, expected);
    let start = f.size;
    let offset = start + BLOCK_SIZE;
    assert_eq!(f.write_at(offset, b"hi", disk), Ok(2));
    assert_eq!(f.size, offset + 2);
    let mut gap = vec![0xff; BLOCK_SIZE + 2];
    assert_eq!(f.read_at(start, &mut gap, disk), Ok(gap.len()));
    assert!(gap[..BLOCK_SIZE].iter().all(|&b| b == 0));
    assert_eq!(&gap[BLOCK_SIZE..], b"hi");
}

#[test]
fn sparse_base_and_truncation_do_not_resurrect_bytes() {
    let mut f = FileData::new(
        4 * BLOCK_SIZE,
        vec![
            Extent {
                logical: BLOCK_SIZE,
                physical_block: 0,
                len: BLOCK_SIZE,
            },
            Extent {
                logical: 2 * BLOCK_SIZE,
                physical_block: 2,
                len: 2 * BLOCK_SIZE,
            },
        ],
    )
    .unwrap();
    let mut buf = vec![1; 2 * BLOCK_SIZE];
    f.read_at(0, &mut buf, |_, _| panic!()).unwrap();
    assert_eq!(buf, vec![0; 2 * BLOCK_SIZE]);
    f.write_at(2 * BLOCK_SIZE, b"before", disk).unwrap();
    f.resize(2 * BLOCK_SIZE + 3);
    f.resize(4 * BLOCK_SIZE);
    f.read_at(2 * BLOCK_SIZE, &mut buf, disk).unwrap();
    assert_eq!(&buf[..3], b"bef");
    assert!(buf[3..].iter().all(|&b| b == 0));
    f.resize(0);
    f.resize(10);
    f.read_at(0, &mut buf, |_, _| panic!()).unwrap();
    assert_eq!(&buf[..10], &[0; 10]);
}

#[test]
fn empty_file_and_overflow() {
    let mut f = FileData::new(0, Vec::new()).unwrap();
    assert_eq!(f.read_at(0, &mut [0; 12], disk), Ok(0));
    assert_eq!(f.write_at(16, b"", disk), Ok(0));
    assert_eq!(f.write_at(usize::MAX, b"!", disk), Err(DataError::Invalid));
    assert_eq!(f.size, 0);
    f.write_at(3, b"ok", |_, _| panic!()).unwrap();
    let mut buf = [1; 5];
    assert_eq!(f.read_at(0, &mut buf, disk), Ok(5));
    assert_eq!(&buf, b"\0\0\0ok");
}

#[test]
fn failed_reads_never_publish_uninitialized_pages() {
    let mut f = file();
    assert_eq!(
        f.write_at(0, b"x", |_, _| Err(DataError::Device)),
        Err(DataError::Device)
    );
    assert!(f.pages.is_empty());
    assert_eq!(
        f.write_at(0, &vec![3; BLOCK_SIZE + 1], |_, _| Err(DataError::Device)),
        Ok(BLOCK_SIZE)
    );
    let mut buf = [0; 2];
    assert_eq!(
        f.read_at(BLOCK_SIZE - 1, &mut buf, |_, _| Err(DataError::Device)),
        Ok(1)
    );
    assert_eq!(buf[0], 3);
}

#[test]
fn disk_ranges_follow_overwrites_holes_and_truncation() {
    let mut data = FileData::new(0, Vec::new()).unwrap();
    let mut expected = Vec::new();
    for (offset, physical, len) in [
        (0, 513, 3 * BLOCK_SIZE),
        (101, 123, 80),
        (87, 1024, 32),
        (128, 400, 2 * BLOCK_SIZE),
        (5 * BLOCK_SIZE, 900, 5),
    ] {
        data.map_range(offset, physical, len).unwrap();
        expected.resize(expected.len().max(offset + len), 0);
        disk(physical, &mut expected[offset..offset + len]).unwrap();
        let mut actual = vec![1; expected.len()];
        assert_eq!(data.read_at(0, &mut actual, disk), Ok(expected.len()));
        assert_eq!(actual, expected);
    }
    assert!(data.pages.is_empty());
    // Writing through a still-open, unlinked fd shadows just those bytes.
    data.write_at(109, b"replacement", disk).unwrap();
    expected[109..120].copy_from_slice(b"replacement");
    data.resize(211);
    data.resize(3 * BLOCK_SIZE);
    expected.truncate(211);
    expected.resize(3 * BLOCK_SIZE, 0);
    let mut actual = vec![1; expected.len()];
    assert_eq!(data.read_at(0, &mut actual, disk), Ok(expected.len()));
    assert_eq!(actual, expected);
    assert_eq!(data.map_range(usize::MAX, 0, 1), Err(DataError::Invalid));
    assert_eq!(data.map_range(1, usize::MAX, 1), Err(DataError::Invalid));
}
