//! Synthetic 4 KiB APFS records. Build the on-disk byte layout directly so
//! these tests catch both offset errors and accidentally discarded extents.
use super::{meta::*, Device};
use crate::error::{Errno, KResult};
use alloc::{sync::Arc, vec, vec::Vec};
use core::mem::size_of;

struct Disk(Vec<u8>);

impl Device for Disk {
    fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let bytes = self.0.get(offset..offset + buf.len()).ok_or(Errno::EIO)?;
        buf.copy_from_slice(bytes);
        Ok(buf.len())
    }

    fn write_buf_at(&self, _: usize, _: &[u8]) -> KResult<usize> {
        panic!("a reader must not modify the volume")
    }

    fn sync(&self) -> KResult<()> {
        Ok(())
    }
}

fn node(flags: BTreeNodeFlags, count: u32) -> BTreeNodePhysical {
    // All fields are integers or arrays of integers.
    let mut node: BTreeNodePhysical = unsafe { core::mem::zeroed() };
    node.btn_flags = flags.bits();
    node.btn_nkeys = count;
    node.btn_table_space.len = if flags.contains(BTreeNodeFlags::BTNODE_FIXED_KV_SIZE) {
        count as u16 * 4
    } else {
        count as u16 * 8
    };
    node
}

#[test]
fn variable_keys_keep_directory_and_multiple_extents() {
    let mut leaf = node(BTreeNodeFlags::BTNODE_LEAF, 4);
    let mut key_offset = 0;
    let mut val_offset = 0;
    let mut add = |index: usize, key: &[u8], val: &[u8]| {
        let data = &mut leaf.btn_data;
        let start = leaf.btn_table_space.len as usize + key_offset;
        data[start..start + key.len()].copy_from_slice(key);
        val_offset += val.len();
        let start = data.len() - val_offset;
        data[start..start + val.len()].copy_from_slice(val);
        for (i, n) in [key_offset, key.len(), val_offset, val.len()]
            .into_iter()
            .enumerate()
        {
            let off = index * 8 + i * 2;
            data[off..off + 2].copy_from_slice(&(n as u16).to_le_bytes());
        }
        key_offset += key.len();
    };
    let mut key = ((APFS_TYPE_DIR_REC as u64) << OBJ_TYPE_SHIFT | 2)
        .to_le_bytes()
        .to_vec();
    key.extend(0x7bb4_9802u32.to_le_bytes()); // Hash of "f" and length including NUL.
    key.extend(b"f\0");
    let mut dir = vec![0; 18];
    dir[..8].copy_from_slice(&3u64.to_le_bytes());
    dir[16] = DrecFlags::DT_REG.bits() as u8;
    add(0, &key, &dir);
    let key = ((APFS_TYPE_INODE as u64) << OBJ_TYPE_SHIFT | 3).to_le_bytes();
    let mut inode = vec![0; size_of::<JInodeVal>() - DEFAULT_XF_LEN];
    inode[8] = 6; // private_id differs from the inode number.
    inode.extend([1, 0, 40, 0, INO_EXT_TYPE_DSTREAM, 0, 40, 0]);
    inode.extend(((BLOCK_SIZE + 3) as u64).to_le_bytes());
    inode.extend([0; 32]);
    add(1, &key, &inode);
    for i in 0..2 {
        let mut key = ((APFS_TYPE_FILE_EXTENT as u64) << OBJ_TYPE_SHIFT | 6)
            .to_le_bytes()
            .to_vec();
        key.extend(((i * BLOCK_SIZE) as u64).to_le_bytes());
        let mut val = vec![0; 24];
        val[..8].copy_from_slice(&(BLOCK_SIZE as u64).to_le_bytes());
        val[8] = 10 + i as u8;
        add(i + 2, &key, &val);
    }
    let device: Arc<dyn Device> = Arc::new(Disk(Vec::new()));
    let mut map = leaf
        .parse_as_fs_tree(&device, &ObjectMap::new(), &volume(true))
        .unwrap();
    let id = map.dir_record_map[&JDrecHashedKey::new(2, "f")].file_id;
    assert_eq!(id, 3);
    assert_eq!(map.file_extent_map.len(), 2);
    let blocks = map
        .file_extent_map
        .values()
        .map(|e| e.phys_block_num)
        .collect::<Vec<_>>();
    assert_eq!(blocks, vec![10, 11]);
    let inode = map.inode_map[&JInodeKey::new(id)].clone();
    let data = map.data_for(id, &inode.read()).unwrap();
    let read = |offset: usize, buf: &mut [u8]| {
        buf.fill((offset / BLOCK_SIZE) as u8);
        Ok(())
    };
    let mut buf = [0; 6];
    assert_eq!(data.read().read_at(BLOCK_SIZE - 2, &mut buf, read), Ok(5));
    assert_eq!(buf, [10, 10, 11, 11, 11, 0]);
    data.write().write_at(BLOCK_SIZE, b"x", read).unwrap();
    drop(data);
    let reopened = map.data_for(id, &inode.read()).unwrap();
    let clone = map.data_for(id + 1, &inode.read()).unwrap();
    reopened.read().read_at(BLOCK_SIZE, &mut buf, read).unwrap();
    assert_eq!(buf[0], b'x');
    clone.read().read_at(BLOCK_SIZE, &mut buf, read).unwrap();
    assert_eq!(buf[0], 11);
}

#[test]
fn fixed_keys_and_noncontiguous_internal_values() {
    let mut root = node(
        BTreeNodeFlags::BTNODE_FIXED_KV_SIZE | BTreeNodeFlags::BTNODE_ROOT,
        1,
    );
    root.btn_level = 1;
    root.btn_o.o_type =
        ObjectTypeFlags::OBJ_PHYSICAL.bits() | ObjectTypes::OBJECT_TYPE_BTREE.bits() as u32;
    root.btn_o.o_subtype = ObjectTypes::OBJECT_TYPE_OMAP.bits() as u32;
    root.btn_data[2] = 24;
    let start = root.btn_data.len() - size_of::<BTreeInfo>() - 24;
    root.btn_data[start..start + 8].copy_from_slice(&1u64.to_le_bytes());
    let mut disk = vec![0; 2 * BLOCK_SIZE];
    let leaf = &mut disk[BLOCK_SIZE..];
    let flags = BTreeNodeFlags::BTNODE_FIXED_KV_SIZE | BTreeNodeFlags::BTNODE_LEAF;
    leaf[32..34].copy_from_slice(&flags.bits().to_le_bytes());
    leaf[36] = 2;
    leaf[42] = 8;
    let data = &mut leaf[56..];
    data[..8].copy_from_slice(&[0, 0, 16, 0, 16, 0, 32, 0]);
    for i in 0..2 {
        data[8 + i * 16] = 77 + i as u8;
        data[16 + i * 16] = 2;
        let start = data.len() - 16 * (i + 1);
        data[start + 8] = 99 + i as u8;
    }
    let sum = crate::utils::calc_fletcher64(&leaf[8..]).unwrap();
    leaf[..8].copy_from_slice(&sum.to_le_bytes());
    let device: Arc<dyn Device> = Arc::new(Disk(disk));
    let map = root.parse_as_object_map(&device).unwrap();
    assert_eq!(map.len(), 2);
    assert_eq!(
        map[&ObjectMapKey {
            ok_oid: 78,
            ok_xid: 2
        }]
            .ov_paddr,
        100
    );
}

#[test]
fn object_versions_are_ordered_and_respect_deletion() {
    let mut map = ObjectMap::new();
    let mut insert = |oid, xid, flags| {
        map.insert(
            ObjectMapKey {
                ok_oid: oid,
                ok_xid: xid,
            },
            ObjectMapValue {
                ov_flags: flags,
                ov_size: BLOCK_SIZE as u32,
                ov_paddr: xid + 10,
            },
        );
    };
    insert(42, 9, 0);
    insert(42, 5, 0);
    insert(41, 2, 0);
    insert(42, 7, ObjectMapValueFlags::OMAP_VAL_DELETED.bits());
    assert_eq!(map.len(), 4);
    assert!(lookup_object(&map, 42, 3).is_none());
    assert_eq!(lookup_object(&map, 42, 6).unwrap().ov_paddr, 15);
    assert!(lookup_object(&map, 42, 7).is_none());
    assert_eq!(lookup_object(&map, 42, 9).unwrap().ov_paddr, 19);
    assert!(lookup_object(&map, 43, 10).is_none());
}

#[test]
fn packed_trees_round_trip_across_levels() {
    use super::BlockLike;
    for fixed in [true, false] {
        let (k, v) = if fixed { (16, 16) } else { (200, 300) };
        let records = (0..500u64)
            .map(|i| {
                let mut key = vec![0; k];
                key[..8].copy_from_slice(&i.to_le_bytes());
                (key, vec![i as u8; v])
            })
            .collect::<Vec<_>>();
        let mut next = 2;
        let blocks = super::pack::tree(
            records.clone(),
            7,
            1,
            &mut next,
            if fixed { 11 } else { 15 },
            true,
            fixed.then_some((k, v)),
        )
        .unwrap();
        assert_eq!(blocks.last().unwrap().0, 1);
        assert_eq!(blocks.len() as u64 + 1, next);
        let mut bytes = vec![0; next as usize * BLOCK_SIZE];
        for (id, block) in blocks {
            let offset = id as usize * BLOCK_SIZE;
            bytes[offset..offset + BLOCK_SIZE].copy_from_slice(&block);
        }
        let dev: Arc<dyn Device> = Arc::new(Disk(bytes));
        let root = dev.load_struct::<BTreeNodePhysical>(1).unwrap();
        let level = root.btn_level;
        assert_eq!(level, if fixed { 1 } else { 2 });
        let mut actual = Vec::new();
        root.level_traverse(&dev, None, |key, value| {
            actual.push((key.to_vec(), value.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(actual, records);
    }
}

#[test]
fn packing_failure_does_not_consume_oids() {
    let mut next = u64::MAX;
    let records = vec![(vec![1; 32], vec![0; 3000]); 2];
    assert_eq!(
        super::pack::tree(records, 1, 1, &mut next, 15, true, None),
        Err(Errno::EOVERFLOW)
    );
    assert_eq!(next, u64::MAX);
    let records = vec![(vec![1; 32], vec![0; BLOCK_SIZE])];
    assert_eq!(
        super::pack::tree(records, 1, 1, &mut next, 15, true, None),
        Err(Errno::ENOSPC)
    );
    assert_eq!(next, u64::MAX);
}

#[test]
fn drec_hashed_key_checks_case_folded_and_case_sensitive_hashes() {
    let make_raw = |name: &[u8], name_len_and_hash: u32| -> JDrecHashedKey {
        let mut buf = [0u8; 255];
        buf[..name.len()].copy_from_slice(name);
        JDrecHashedKey {
            hdr: JKey {
                obj_id_and_type: ((APFS_TYPE_DIR_REC as u64) << OBJ_TYPE_SHIFT) | 2,
            },
            name_len_and_hash,
            name: buf,
        }
    };
    let make_with_hash = |name: &str, case_insensitive: bool| -> JDrecHashedKey {
        let hash = JDrecHashedKey::compute_hash(name, case_insensitive);
        make_raw(
            name.as_bytes(),
            (hash << J_DREC_HASH_SHIFT) | (name.len() as u32 + 1),
        )
    };

    // Known Linux mkapfs vectors (case-insensitive).
    let root = make_raw(b"root", 0xb671_e400 | 5);
    let private_dir = make_raw(b"private-dir", 0xaca6_8c00 | 12);
    assert_eq!(
        (private_dir.name_len_and_hash & J_DREC_HASH_MASK) >> J_DREC_HASH_SHIFT,
        0xaca6_8c00 >> 10
    );
    assert!(root.check(&volume(true)));
    assert!(root.check_hash(true));
    assert!(root.check_hash(false));
    assert!(private_dir.check(&volume(true)));
    assert!(private_dir.check_hash(true));
    assert!(private_dir.check_hash(false));

    // Case-insensitive volumes fold uppercase, NFD, and full case-folding cases.
    let upper_root_ci = make_raw(b"ROOT", 0xb671_e400 | 5);
    assert!(upper_root_ci.check(&volume(true)));
    assert!(upper_root_ci.check_hash(true));
    assert!(!upper_root_ci.check_hash(false));

    assert_eq!(
        JDrecHashedKey::compute_hash("É", true),
        JDrecHashedKey::compute_hash("e\u{301}", true)
    );
    assert_eq!(
        JDrecHashedKey::compute_hash("Straße", true),
        JDrecHashedKey::compute_hash("STRASSE", true)
    );
    assert_eq!(
        JDrecHashedKey::compute_hash("µ", true),
        JDrecHashedKey::compute_hash("μ", true)
    );
    assert_eq!(
        JDrecHashedKey::compute_hash("ς", true),
        JDrecHashedKey::compute_hash("Σ", true)
    );

    // Case-sensitive volumes preserve case while still normalizing NFD.
    let upper_root_cs = make_with_hash("ROOT", false);
    assert_ne!(
        JDrecHashedKey::compute_hash("ROOT", false),
        JDrecHashedKey::compute_hash("root", false)
    );
    assert!(upper_root_cs.check(&volume(false)));
    assert!(upper_root_cs.check_hash(false));
    assert!(!upper_root_cs.check_hash(true));
    assert_eq!(
        JDrecHashedKey::compute_hash("É", false),
        JDrecHashedKey::compute_hash("E\u{301}", false)
    );

    // Corrupted hashes, invalid lengths, missing NUL, invalid UTF-8, and wrong key types fail.
    let bad_hash = make_raw(b"root", (0xb671_e400 ^ (1 << 10)) | 5);
    assert!(!bad_hash.check(&volume(true)));
    assert!(!bad_hash.check_hash(true));
    assert!(!bad_hash.check_hash(false));

    let zero_len = make_raw(b"root", 0xb671_e400);
    assert!(!zero_len.check(&volume(true)));

    let missing_nul = make_raw(b"rootX", 0xb671_e400 | 5);
    assert!(!missing_nul.check(&volume(true)));

    let bad_utf8 = make_raw(
        &[0xff, 0xfe],
        (JDrecHashedKey::compute_hash("", true) << 10) | 3,
    );
    assert!(!bad_utf8.check(&volume(true)));

    let mut wrong_type = root.clone();
    wrong_type.hdr.obj_id_and_type = ((APFS_TYPE_INODE as u64) << OBJ_TYPE_SHIFT) | 2;
    assert!(!wrong_type.check(&volume(true)));

    assert!(!volume(false).is_case_insensitive());
    assert!(volume(true).is_case_insensitive());
}

fn volume(case_insensitive: bool) -> ApfsSuperblock {
    let mut sb: ApfsSuperblock = unsafe { core::mem::zeroed() };
    if case_insensitive {
        sb.apfs_incompatible_features = APFS_INCOMPAT_CASE_INSENSITIVE;
    }
    sb
}

// Exercise the catalog parser with the exact key length from the node TOC.
fn parse_drec(tail: &[u8], ci: bool) -> KResult<FsMap> {
    let mut leaf = node(BTreeNodeFlags::BTNODE_LEAF, 1);
    let mut key = ((APFS_TYPE_DIR_REC as u64) << OBJ_TYPE_SHIFT | 2)
        .to_le_bytes()
        .to_vec();
    key.extend(tail);
    let data = &mut leaf.btn_data;
    for (i, n) in [0u16, key.len() as u16, 18, 18].into_iter().enumerate() {
        data[2 * i..2 * i + 2].copy_from_slice(&n.to_le_bytes());
    }
    data[8..8 + key.len()].copy_from_slice(&key);
    let end = data.len();
    data[end - 18..end - 10].copy_from_slice(&3u64.to_le_bytes());
    data[end - 2] = DrecFlags::DT_REG.bits() as u8;
    let device: Arc<dyn Device> = Arc::new(Disk(Vec::new()));
    leaf.parse_as_fs_tree(&device, &ObjectMap::new(), &volume(ci))
}

fn drec(field: u32, name: &[u8]) -> Vec<u8> {
    [field.to_le_bytes().as_slice(), name].concat()
}

#[test]
fn catalog_checks_hash_in_the_volume_mode_only() {
    for (ci, field) in [(true, 0xb671_e405), (false, 0x5c30_cc05)] {
        let key = drec(field, b"ROOT\0");
        let fs = parse_drec(&key, ci).unwrap();
        assert!(fs
            .dir_record_map
            .contains_key(&JDrecHashedKey::new(2, "ROOT")));
        assert!(matches!(parse_drec(&key, !ci), Err(Errno::EINVAL)));
    }
    let root = 0xb671_e405;
    assert!(parse_drec(&drec(root, b"root\0"), true).is_ok());
    for bit in J_DREC_HASH_SHIFT..32 {
        let key = drec(root ^ (1 << bit), b"root\0");
        assert!(matches!(parse_drec(&key, true), Err(Errno::EINVAL)));
    }
}

#[test]
fn catalog_checks_original_directory_key_length_and_terminator() {
    for tail in [
        vec![0; 3],
        drec(0xb671_e405, b"root"),
        drec(0xb671_e405, b"root\0\0"),
        drec(0xb671_e405, b"rootX"),
        drec(0xb671_e405, b"ro\0t\0"),
        drec(0xb671_e405, b"roo\xff\0"),
        drec(0xffff_fc01, b"\0"),
        drec(0, b""),
        drec(256, &[0; 256]),
    ] {
        assert!(matches!(parse_drec(&tail, true), Err(Errno::EINVAL)));
    }
    let name = "x".repeat(254);
    let field = (JDrecHashedKey::compute_hash(&name, true) << J_DREC_HASH_SHIFT) | 255;
    let mut bytes = name.into_bytes();
    bytes.push(0);
    assert!(parse_drec(&drec(field, &bytes), true).is_ok());
}

#[test]
fn catalog_checks_unicode9_folds_and_preserves_case_sensitive_names() {
    // Both spellings are three UTF-8 bytes. The hash covers f, f, i in UTF-32LE.
    let ligature = drec(0xa0db_4804, "ﬃ\0".as_bytes());
    assert!(parse_drec(&ligature, true).is_ok());
    assert!(matches!(parse_drec(&ligature, false), Err(Errno::EINVAL)));
    for (original, folded) in [
        ("ﬃ", "ffi"),
        ("ﬄ", "ffl"),
        ("\u{fb13}", "մն"),
        ("\u{ab70}", "\u{13a0}"),   // Cherokee folds to uppercase.
        ("\u{10400}", "\u{10428}"), // Deseret, outside the BMP.
    ] {
        let hash = JDrecHashedKey::compute_hash;
        assert_eq!(hash(original, true), hash(folded, true));
        assert_ne!(hash(original, false), hash(folded, false));
    }
}
