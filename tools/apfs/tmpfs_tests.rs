//! File contents, limits and namespace changes of tmpfs.
use crate::{
    error::Errno,
    tmpfs::{self, seal, Options},
    vfs::*,
    vfs_tests::{mkdir, root},
};
use std::sync::{Arc, Barrier};

const PAGE: usize = 4096;

fn file(dir: &dyn Inode, name: &str) -> Arc<dyn Inode> {
    dir.create(name, Create::root(FileType::File, 0o644))
        .unwrap()
}

fn limited(text: &str) -> Arc<dyn Inode> {
    let mut options = Options::new(0o1777, 0, 0);
    options.parse(text, |id, _| Ok(id)).unwrap();
    tmpfs::mount(&options).unwrap()
}

fn contents(node: &Arc<dyn Inode>) -> Vec<u8> {
    let mut data = vec![0xff; node.metadata().unwrap().size + 1];
    let len = node.read_at(0, &mut data).unwrap();
    data.truncate(len);
    data
}

fn free_pages(node: &dyn Inode) -> usize {
    node.fs().unwrap().info().bfree
}

fn mapped(node: &dyn Inode, index: usize) -> Arc<crate::mm::Frame> {
    let node = node.downcast_ref::<tmpfs::Node>().unwrap();
    node.page(index).unwrap()
}

/// Random writes, truncations and reads against a plain vector.
#[test]
fn files_match_a_model() {
    let dir = limited("size=8m");
    let node = file(&*dir, "data");
    let mut model: Vec<u8> = Vec::new();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize % n
    };
    // Some pages are mapped for a while, and store beyond the end as well.
    let mut maps = Vec::new();
    for step in 0..20_000 {
        let offset = random(20 * PAGE);
        let len = random(3 * PAGE) + 1;
        match random(8) {
            0..=2 => {
                let data: Vec<u8> = (0..len).map(|i| (step + i) as u8 | 1).collect();
                assert_eq!(node.write_at(offset, &data), Ok(len));
                model.resize(model.len().max(offset + len), 0);
                model[offset..offset + len].copy_from_slice(&data);
            }
            3 => {
                node.resize(offset).unwrap();
                model.resize(offset, 0);
            }
            4 if maps.len() < 6 => maps.push((offset / PAGE, mapped(&*node, offset / PAGE))),
            5 if !maps.is_empty() => {
                maps.swap_remove(random(maps.len()));
            }
            6 if !maps.is_empty() => {
                let (index, frame) = &maps[random(maps.len())];
                let at = offset % PAGE;
                frame.write(at, &[7]);
                if let Some(byte) = model.get_mut(index * PAGE + at) {
                    *byte = 7;
                }
            }
            _ => {
                let mut data = vec![0xff; len];
                let expected = model.get(offset..).unwrap_or(&[]);
                let expected = &expected[..expected.len().min(len)];
                assert_eq!(node.read_at(offset, &mut data), Ok(expected.len()));
                assert_eq!(&data[..expected.len()], expected);
            }
        }
        assert_eq!(node.metadata().unwrap().size, model.len());
    }
    assert_eq!(contents(&node), model);
    drop(maps);
    node.resize(0).unwrap();
    assert_eq!(free_pages(&*dir), 2048);
    assert_eq!(node.metadata().unwrap().blocks, 0);
}

#[test]
fn holes_take_no_memory_and_mappings_fill_them() {
    let dir = limited("size=64k");
    let node = file(&*dir, "sparse");
    node.write_at(1 << 40, b"end").unwrap();
    let meta = node.metadata().unwrap();
    assert_eq!((meta.size, meta.blocks), ((1 << 40) + 3, 1));
    let mut data = [1; 64];
    assert_eq!(node.read_at(1 << 30, &mut data), Ok(64));
    assert_eq!(data, [0; 64]);
    let page = mapped(&*node, 5);
    page.write(9, b"mapped");
    let mut data = [1; 6];
    assert_eq!(node.read_at(5 * PAGE + 9, &mut data), Ok(6));
    assert_eq!(&data, b"mapped");
    node.write_at(5 * PAGE, b"written").unwrap();
    page.read(0, &mut data);
    assert_eq!(&data, b"writte");
    // The frame stays with the file across a truncation.
    node.resize(0).unwrap();
    page.read(0, &mut data);
    assert_eq!(data, [0; 6]);
    page.write(0, b"behind");
    node.resize(6 * PAGE).unwrap();
    assert!(contents(&node).iter().all(|&byte| byte == 0));
    page.write(0, b"shared");
    assert_eq!(&contents(&node)[5 * PAGE..][..6], b"shared");
}

#[test]
fn limits_apply_to_pages_and_inodes() {
    let dir = limited("size=10k,nr_inodes=4,mode=700,uid=5,gid=6");
    let meta = dir.metadata().unwrap();
    assert_eq!((meta.mode, meta.uid, meta.gid), (0o700, 5, 6));
    let info = dir.fs().unwrap().info();
    assert_eq!(
        (info.blocks, info.bfree, info.files, info.ffree),
        (3, 3, 4, 3)
    );
    let node = file(&*dir, "a");
    // A write that runs out of space keeps what it has stored.
    assert_eq!(node.write_at(PAGE, &[3; 5 * PAGE]), Ok(3 * PAGE));
    assert_eq!(node.write_at(0, b"x"), Err(Errno::ENOSPC));
    assert_eq!(node.metadata().unwrap().size, 4 * PAGE);
    assert_eq!(node.write_at(PAGE, b"over"), Ok(4));
    file(&*dir, "b");
    file(&*dir, "c");
    let attrs = Create::root(FileType::File, 0o644);
    assert_eq!(dir.create("d", attrs).err(), Some(Errno::ENOSPC));

    let fs = tmpfs::instance(&*dir).unwrap();
    let configure = |text: &str| fs.configure(text, |id, _| Ok(id));
    assert_eq!(configure("size=8k"), Err(Errno::EINVAL));
    assert_eq!(configure("size=16k,nr_inodes=3"), Err(Errno::EINVAL));
    assert_eq!(free_pages(&*dir), 0);
    configure("nr_inodes=0").unwrap();
    assert_eq!(free_pages(&*dir), 0);
    configure("nr_blocks=5").unwrap();
    dir.create("d", attrs).unwrap();
    assert_eq!(free_pages(&*dir), 2);
    // An open file keeps its memory after the last name is gone.
    dir.unlink("a").unwrap();
    assert_eq!(free_pages(&*dir), 2);
    drop(node);
    assert_eq!(free_pages(&*dir), 5);

    for text in [
        "size=",
        "size=k",
        "size=-1",
        "size=1x",
        "size",
        "mode=8",
        "mode=17777",
        "uid=x",
        "nr_inodes=99999999999t",
        "size=99999999999999999999",
        "size=99999999999999%",
        "other=1",
    ] {
        let mut options = Options::new(0, 0, 0);
        let result = options.parse(text, |id, _| Ok(id));
        assert_eq!(result, Err(Errno::EINVAL), "{text}");
    }
    let mut options = Options::new(0, 0, 0);
    options.parse("size=50%", |id, _| Ok(id)).unwrap();
    let half = options.size.unwrap();
    assert!((1 << 29) - half < 2 * PAGE);
    let result = options.parse("uid=3", |_, _| Err(Errno::EPERM));
    assert_eq!(result, Err(Errno::EPERM));
}

#[test]
fn links_count_names() {
    let dir = root();
    let node = file(&*dir, "one");
    node.write_at(0, b"text").unwrap();
    dir.link("two", &node).unwrap();
    assert_eq!(dir.link("two", &node), Err(Errno::EEXIST));
    assert_eq!(node.metadata().unwrap().nlinks, 2);
    dir.unlink("one").unwrap();
    assert_eq!(contents(&dir.find("two").unwrap()), b"text");
    dir.unlink("two").unwrap();
    assert_eq!(node.metadata().unwrap().nlinks, 0);
    assert_eq!(dir.link("three", &node), Err(Errno::ENOENT));
    assert_eq!(dir.link("dir", &mkdir(&*dir, "sub")), Err(Errno::EPERM));
    assert_eq!(dir.link("far", &file(&*root(), "x")), Err(Errno::EXDEV));
    let special = Create {
        rdev: make_dev(1, 3),
        ..Create::root(FileType::CharDevice, 0o600)
    };
    let node = dir.create("null", special).unwrap();
    assert_eq!(node.metadata().unwrap().rdev, make_dev(1, 3));
    let long = "n".repeat(256);
    assert_eq!(dir.link(&long, &node), Err(Errno::ENAMETOOLONG));
}

#[test]
fn renames_follow_posix() {
    let top = root();
    let links = |node: &dyn Inode| node.metadata().unwrap().nlinks;
    let (a, b) = (mkdir(&*top, "a"), mkdir(&*top, "b"));
    let sub = mkdir(&*a, "sub");
    assert_eq!((links(&*top), links(&*a), links(&*b)), (4, 3, 2));
    a.rename("sub", &b, "moved").unwrap();
    assert_eq!((links(&*a), links(&*b)), (2, 3));
    assert_eq!(a.find("sub").err(), Some(Errno::ENOENT));
    assert!(Arc::ptr_eq(&sub.find("..").unwrap(), &b));
    assert_eq!(top.rename("b", &sub, "loop"), Err(Errno::EINVAL));
    assert_eq!(top.rename("b", &b, "loop"), Err(Errno::EINVAL));

    let (x, y) = (file(&*a, "x"), file(&*b, "y"));
    assert_eq!(a.rename("x", &b, "moved"), Err(Errno::EISDIR));
    assert_eq!(b.rename("moved", &a, "x"), Err(Errno::ENOTDIR));
    a.rename("x", &b, "y").unwrap();
    assert_eq!((links(&*x), links(&*y)), (1, 0));
    assert!(Arc::ptr_eq(&b.find("y").unwrap(), &x));
    // Two names of one file: nothing happens.
    b.link("z", &x).unwrap();
    b.rename("y", &b, "z").unwrap();
    assert_eq!(links(&*x), 2);
    assert!(b.find("y").is_ok() && b.find("z").is_ok());

    let inner = file(&*sub, "inner");
    let empty = mkdir(&*a, "empty");
    assert_eq!(a.rename("empty", &b, "moved"), Err(Errno::ENOTEMPTY));
    sub.unlink("inner").unwrap();
    assert_eq!(links(&*inner), 0);
    a.rename("empty", &b, "moved").unwrap();
    assert_eq!((links(&*a), links(&*b), links(&*sub)), (2, 3, 0));
    assert!(Arc::ptr_eq(&b.find("moved").unwrap(), &empty));
    // Nothing can be added to the directory that was replaced.
    let attrs = Create::root(FileType::File, 0);
    assert_eq!(sub.create("late", attrs).err(), Some(Errno::ENOENT));
    b.rename("moved", &b, "again").unwrap();
    assert_eq!(links(&*b), 3);
    assert_eq!(b.rename("moved", &b, "x"), Err(Errno::ENOENT));
    assert_eq!(b.rename("y", &root(), "y"), Err(Errno::EXDEV));
}

#[test]
fn deep_trees_go_without_recursion() {
    let dir = limited("nr_inodes=200001");
    let mut node = dir.clone();
    for _ in 0..200_000 {
        node = mkdir(&*node, "d");
    }
    drop(node);
    let fs = dir.fs().unwrap();
    assert_eq!(fs.info().ffree, 0);
    // The stack of a test thread is not big enough for a nested drop.
    std::thread::Builder::new()
        .stack_size(64 << 10)
        .spawn(move || drop(dir))
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(fs.info().ffree, 200_001);
}

/// Writers fill holes and truncate while others map the same pages.
#[test]
fn concurrent_users_agree_on_frames() {
    let dir = limited("size=1m");
    let node = file(&*dir, "busy");
    let start = Barrier::new(6);
    std::thread::scope(|threads| {
        for id in 0..6u8 {
            let (node, start) = (&node, &start);
            threads.spawn(move || {
                start.wait();
                for round in 0..3000 {
                    let index = (round * 7 + id as usize) % 32;
                    match id {
                        0 | 1 => {
                            node.write_at(index * PAGE, &[id + 1; PAGE]).unwrap();
                        }
                        2 if round % 50 == 0 => node.resize(index * PAGE).unwrap(),
                        _ => {
                            let first = mapped(&**node, index);
                            let second = mapped(&**node, index);
                            assert!(Arc::ptr_eq(&first, &second));
                        }
                    }
                    let mut data = [0xaa; PAGE];
                    let len = node.read_at(index * PAGE, &mut data).unwrap();
                    assert!(data[..len].iter().all(|byte| matches!(byte, 0..=2)));
                }
            });
        }
    });
    node.resize(0).unwrap();
    assert_eq!(free_pages(&*dir), 256);
}

#[test]
fn files_without_a_name_disappear_with_the_last_reference() {
    let create = Create {
        uid: 7,
        gid: 8,
        ..Create::root(FileType::File, 0o666)
    };
    let node: Arc<dyn Inode> = tmpfs::anonymous(create, 0).unwrap();
    let meta = node.metadata().unwrap();
    assert_eq!(
        (meta.nlinks, meta.mode, meta.uid, meta.gid),
        (0, 0o666, 7, 8)
    );
    assert_eq!(node.write_at(PAGE, b"data"), Ok(4));
    let fs = node.fs().unwrap();
    let free = fs.info().ffree;
    let dir = root();
    assert_eq!(dir.link("name", &node).err(), Some(Errno::EXDEV));
    drop(node);
    assert!(fs.info().ffree > free);
}

#[test]
fn seals_forbid_changes() {
    let new = |seals| {
        let attrs = Create::root(FileType::File, 0o666);
        let node: Arc<dyn Inode> = tmpfs::anonymous(attrs, seals).unwrap();
        assert_eq!(node.write_at(0, &[1; 100]), Ok(100));
        node
    };
    let add = |node: &Arc<dyn Inode>, seals, mapped| {
        let node = node.downcast_ref::<tmpfs::Node>().unwrap();
        node.seal(seals, mapped)?;
        node.seals()
    };
    let denied = Err(Errno::EPERM);

    let node = new(0);
    assert_eq!(add(&node, seal::SHRINK, true), Ok(seal::SHRINK));
    assert_eq!((node.resize(99), node.resize(200)), (denied, Ok(())));
    assert_eq!(add(&node, seal::GROW, true), Ok(seal::SHRINK | seal::GROW));
    assert_eq!((node.resize(201), node.resize(200)), (denied, Ok(())));
    assert_eq!(node.write_at(150, &[2; 50]), Ok(50));
    assert_eq!(node.write_at(150, &[2; 51]).err(), Some(Errno::EPERM));
    assert_eq!(node.write_at(5000, &[2]).err(), Some(Errno::EPERM));
    assert_eq!(add(&node, seal::WRITE, true), Err(Errno::EBUSY));
    add(&node, seal::FUTURE_WRITE, true).unwrap();
    assert_eq!(node.write_at(0, &[3]).err(), Some(Errno::EPERM));
    add(&node, seal::WRITE | seal::SEAL, false).unwrap();
    assert_eq!(add(&node, 0, false), Err(Errno::EPERM));
    assert_eq!(contents(&node)[..100], [1; 100]);

    // Only the execute bits are fixed.
    let chmod = |node: &Arc<dyn Inode>, mode| {
        node.update(Change::Checked(&|_| {
            Ok(Patch {
                mode: Some(mode),
                ..Patch::default()
            })
        }))
    };
    let node = new(seal::EXEC);
    assert_eq!((chmod(&node, 0o777), chmod(&node, 0o600)), (denied, Ok(())));
    // A program that stays executable cannot change any more.
    let node = new(0);
    chmod(&node, 0o700).unwrap();
    assert_eq!(add(&node, seal::EXEC, true), Err(Errno::EBUSY));
    let all = seal::ALL & !seal::SEAL;
    assert_eq!(add(&node, seal::EXEC, false), Ok(all));
    // Other files have no seals and cannot get any.
    let plain = file(&*root(), "plain");
    assert_eq!(add(&plain, seal::WRITE, false), Err(Errno::EPERM));
}
