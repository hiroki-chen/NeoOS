//! Exercise the same walker and inode locks as the kernel.
use crate::{
    error::{Errno, KResult},
    mount::{self, MountNamespace, Tree, RDONLY},
    tmpfs,
    vfs::*,
};
use std::sync::{Arc, Barrier};

fn root() -> Arc<dyn Inode> {
    tmpfs::root(10, 20, 0o755).unwrap()
}

fn mkdir(parent: &dyn Inode, name: &str) -> Arc<dyn Inode> {
    parent
        .create(name, Create::root(FileType::Dir, 0o755))
        .unwrap()
}

pub(super) fn boot() -> Tree {
    let mut tree = Tree::new();
    let base = root();
    let dev = root();
    let pts = root();
    mkdir(&*base, "dev");
    mkdir(&*dev, "pts");
    mkdir(&*pts, "child");
    base.create("absolute", Create::symlink("/dev/pts", 1, 2))
        .unwrap();
    dev.create("relative", Create::symlink("../absolute", 1, 2))
        .unwrap();
    dev.create("loop", Create::symlink("loop", 1, 2)).unwrap();
    tree.mount_boot("/", "tmpfs", true, base.fs().unwrap(), None)
        .unwrap();
    tree.mount_boot("/dev", "devfs", true, dev.fs().unwrap(), Some(base))
        .unwrap();
    tree.mount_boot("/dev/pts", "devpts", true, pts.fs().unwrap(), Some(dev))
        .unwrap();
    tree
}

fn walk(tree: &Tree, path: &str) -> KResult<(Arc<dyn Inode>, String)> {
    tree.walk(
        tree.point("/").unwrap(),
        "",
        path,
        true,
        |_| Ok(()),
        |_| Ok(()),
    )
    .map(|(node, name, _)| (node, name))
}

#[test]
fn mount_roots_and_dotdot_use_visible_parents() {
    let private = MountNamespace::new(1, 1, None).unwrap();
    for tree in [crate::boot_tree(), &*private.tree.read()] {
        let pts = tree.point("/dev/pts").unwrap();
        for path in [
            "/dev/pts",
            "/dev/pts/child/..",
            "/dev/relative",
            "/absolute",
        ] {
            let (node, canonical) = walk(tree, path).unwrap();
            assert!(Arc::ptr_eq(&node, &pts));
            assert_eq!(canonical, "/dev/pts");
        }
        for (path, expected) in [
            ("/dev/pts/..", "/dev"),
            ("/dev/pts/../../..", "/"),
            ("/absolute/../pts", "/dev/pts"),
        ] {
            let (node, canonical) = walk(tree, path).unwrap();
            assert_eq!(canonical, expected);
            assert!(Arc::ptr_eq(&node, &tree.point(expected).unwrap()));
        }
        assert_eq!(walk(tree, "/dev/loop").err(), Some(Errno::ELOOP));
        assert_eq!(tree.check_change("/", "dev"), Err(Errno::EBUSY));
    }
}

#[test]
fn overmount_hides_children_until_detach() {
    let mut tree = boot().private_copy();
    let original = tree.point("/dev/pts").unwrap();
    let cover = root();
    let visible = mkdir(&*cover, "pts");
    tree.attach("/dev".into(), cover, "tmpfs", RDONLY, None)
        .unwrap();
    let (node, _) = walk(&tree, "/dev/pts").unwrap();
    assert_eq!(node.identity(), visible.identity());
    assert_eq!(mount::writable(&*node), Err(Errno::EROFS));
    tree.detach("/dev", false).unwrap();
    assert!(Arc::ptr_eq(&walk(&tree, "/dev/pts").unwrap().0, &original));
}

// A namespace link's display name is not a component in the parent.
struct ObjectLink(Arc<dyn Inode>);
impl Inode for ObjectLink {
    fn metadata(&self) -> KResult<Metadata> {
        Ok(Metadata {
            type_: FileType::SymLink,
            ..self.0.metadata()?
        })
    }
    fn read_link(&self) -> KResult<Link<'_>> {
        Ok(Link::Object {
            name: "mnt:[3]".into(),
            node: self.0.clone(),
        })
    }
}

#[test]
fn object_link_checks_access_before_follow_and_supports_nofollow() {
    let mut tree = boot().private_copy();
    let target = root();
    let object: Arc<dyn Inode> = Arc::new(ObjectLink(target.clone()));
    tree.attach("/absolute".into(), object.clone(), "proc", 0, None)
        .unwrap();
    let resolve = |follow| {
        tree.walk(
            tree.point("/").unwrap(),
            "",
            "/absolute",
            follow,
            |_| Ok(()),
            |_| Err(Errno::EACCES),
        )
    };
    assert_eq!(resolve(true).err(), Some(Errno::EACCES));
    let link = resolve(false).unwrap().0;
    assert!(Arc::ptr_eq(&link, &object));
    assert_eq!(link.read_link().unwrap().text(), "mnt:[3]");
    assert!(Arc::ptr_eq(&walk(&tree, "/absolute").unwrap().0, &target));
    assert_eq!(walk(&tree, "/absolute").unwrap().1, "/absolute");
}

#[test]
fn directory_rewind_refreshes_even_at_zero() {
    let dir = root();
    let mut cursor = Cursor::directory(&*dir).unwrap();
    let file = dir
        .create("new", Create::root(FileType::File, 0o644))
        .unwrap();
    assert_eq!(cursor.seek(&*dir, Seek::Cur(0)), Ok(0));
    assert!(!cursor
        .entries()
        .unwrap()
        .iter()
        .any(|entry| entry.name == "new"));
    assert_eq!(cursor.seek(&*dir, Seek::Start(0)), Ok(0));
    let entry = cursor
        .entries()
        .unwrap()
        .iter()
        .find(|entry| entry.name == "new")
        .unwrap();
    assert_eq!(entry.kind, FileType::File);
    assert_eq!(entry.inode, file.metadata().unwrap().inode);
    assert_eq!(cursor.seek(&*dir, Seek::Start(3)), Ok(3));
    assert_eq!(cursor.seek(&*dir, Seek::Cur(-4)), Err(Errno::EINVAL));
    assert_eq!(cursor.offset, 3);
    dir.unlink("new").unwrap();
    dir.create("new", Create::symlink("elsewhere", 3, 4))
        .unwrap();
    assert_eq!(cursor.seek(&*dir, Seek::Start(0)), Ok(0));
    assert_eq!(
        cursor
            .entries()
            .unwrap()
            .iter()
            .find(|entry| entry.name == "new")
            .unwrap()
            .kind,
        FileType::SymLink
    );
}

#[test]
fn anonymous_defaults_and_device_numbers() {
    let node: Arc<dyn Inode> = Arc::new(Anonymous(Metadata {
        type_: FileType::File,
        ..root().metadata().unwrap()
    }));
    assert!(node.fs().is_none());
    assert_eq!(node.read_link().err(), Some(Errno::EINVAL));
    assert_eq!(node.read_at(0, &mut []), Err(Errno::EOPNOTSUPP));
    assert_eq!(node.write_at(0, &[]), Err(Errno::EOPNOTSUPP));
    assert_eq!(node.sync(), Err(Errno::EOPNOTSUPP));
    assert_eq!(node.resize(0), Err(Errno::EOPNOTSUPP));
    assert_eq!(
        node.update(Change::Modified(Timestamp::default())),
        Err(Errno::EOPNOTSUPP)
    );
    assert_eq!(node.find(".").err(), Some(Errno::ENOTDIR));
    assert_eq!(node.list().err(), Some(Errno::ENOTDIR));
    assert_eq!(
        node.create("x", Create::root(FileType::File, 0)).err(),
        Some(Errno::ENOTDIR)
    );
    assert_eq!(node.rename("x", &node, "y"), Err(Errno::ENOTDIR));
    assert_eq!(node.unlink("x"), Err(Errno::ENOTDIR));
    assert_eq!(node.link("x", &node), Err(Errno::ENOTDIR));
    for (a, b) in [
        (1, 3),
        (0xfff, 0xff),
        (0x12345678, 0x9abcdef0),
        (u32::MAX, u32::MAX),
    ] {
        let dev = make_dev(a as usize, b as usize);
        assert_eq!((major(dev), minor(dev)), (a, b));
    }
}

fn stamp(sec: i64) -> Timestamp {
    Timestamp { sec, nsec: 42 }
}

#[test]
fn checked_edits_see_current_owner_and_clear_setid() {
    let dir = root();
    let attrs = Create {
        uid: 11,
        gid: 12,
        ..Create::root(FileType::File, 0o6755)
    };
    let file = dir.create("owned", attrs).unwrap();
    let initial = file.metadata().unwrap();
    assert_eq!((initial.uid, initial.gid, initial.mode), (11, 12, 0o6755));
    file.update(Change::Checked(&|cur| {
        Ok(Patch::chown(cur, Some(44), None, stamp(700)))
    }))
    .unwrap();
    let chmod = |cur: Permissions| {
        if cur.uid != initial.uid {
            return Err(Errno::EPERM);
        }
        Ok(Patch {
            mode: Some(0o700),
            ..Patch::default()
        })
    };
    assert_eq!(file.update(Change::Checked(&chmod)), Err(Errno::EPERM));
    file.update(Change::Modified(stamp(3))).unwrap();
    let meta = file.metadata().unwrap();
    assert_eq!((meta.uid, meta.gid, meta.mode), (44, 12, 0o755));
    assert_eq!((meta.mtime, meta.ctime), (stamp(3), stamp(700)));
}

#[test]
fn concurrent_chmod_chown_and_timestamps_preserve_independent_fields() {
    const COUNT: u32 = 4000;
    let dir = root();
    let file = dir
        .create("shared", Create::root(FileType::File, 0o6755))
        .unwrap();
    let start = Barrier::new(3);
    std::thread::scope(|threads| {
        for role in 0..3 {
            let start = &start;
            let file = file.clone();
            threads.spawn(move || {
                start.wait();
                for n in 1..=COUNT {
                    let now = stamp(i64::from(n));
                    match role {
                        0 => file.update(Change::Checked(&|_| {
                            Ok(Patch {
                                mode: Some((n & 0o777) as u16),
                                ctime: Some(now),
                                ..Patch::default()
                            })
                        })),
                        1 => file.update(Change::Checked(&|cur| {
                            Ok(Patch::chown(cur, Some(n), Some(n + 1), now))
                        })),
                        _ => {
                            file.update(Change::Accessed(Timestamp {
                                sec: now.sec,
                                nsec: 0,
                            }))
                            .unwrap();
                            file.update(Change::Modified(stamp(i64::from(n + COUNT))))
                        }
                    }
                    .unwrap();
                    let m = file.metadata().unwrap();
                    assert!(m.ctime >= now);
                    if m.uid != 0 {
                        assert_eq!(m.gid, m.uid + 1);
                        assert_eq!(m.mode & 0o6000, 0);
                    }
                    match role {
                        0 => assert_eq!(m.mode, (n & 0o777) as u16),
                        1 => assert_eq!(m.uid, n),
                        _ => assert_eq!(m.mtime, stamp(i64::from(n + COUNT))),
                    }
                }
            });
        }
    });
    let m = file.metadata().unwrap();
    assert_eq!(
        (m.uid, m.gid, m.mode),
        (COUNT, COUNT + 1, (COUNT & 0o777) as u16)
    );
    assert_eq!(
        m.atime,
        Timestamp {
            sec: i64::from(COUNT),
            nsec: 0
        }
    );
    assert_eq!(m.ctime, stamp(2 * i64::from(COUNT)));
}
