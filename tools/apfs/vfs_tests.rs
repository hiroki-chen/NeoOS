//! Exercise the same walker and inode locks as the kernel.
use crate::{
    error::{Errno, KResult},
    mount::{self, MountNamespace, New, Place, Tree, NOEXEC, RDONLY},
    tmpfs,
    vfs::*,
};
use std::sync::{Arc, Barrier};

pub(super) fn root() -> Arc<dyn Inode> {
    tmpfs::mount(&tmpfs::Options::new(0o755, 10, 20)).unwrap()
}

pub(super) fn mkdir(parent: &dyn Inode, name: &str) -> Arc<dyn Inode> {
    parent
        .create(name, Create::root(FileType::Dir, 0o755))
        .unwrap()
}

fn boot() -> MountNamespace {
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
    tree.mount_boot("/", "tmpfs", 0, base.fs().unwrap(), None)
        .unwrap();
    tree.mount_boot("/dev", "devfs", 0, dev.fs().unwrap(), Some(base))
        .unwrap();
    tree.mount_boot("/dev/pts", "devpts", 0, pts.fs().unwrap(), Some(dev))
        .unwrap();
    MountNamespace::initial(tree)
}

fn new(node: &Arc<dyn Inode>, fs: &'static str, flags: u64) -> New<'static> {
    New {
        node: node.clone(),
        fs,
        source: "none",
        flags,
        required: 0,
        owner: 1,
    }
}

fn attach(ns: &MountNamespace, path: &str, node: &Arc<dyn Inode>, flags: u64) -> KResult<()> {
    let parent = path.rsplit_once('/').unwrap().0;
    let parent = walk(&ns.tree.read(), &format!("{parent}/"))?.0;
    ns.change(|tree| tree.attach(path.into(), &parent, new(node, "tmpfs", flags)))
}

fn walk(tree: &Tree, path: &str) -> KResult<(Arc<dyn Inode>, String)> {
    place(tree, path).map(|place| (place.node, place.path))
}

fn place(tree: &Tree, path: &str) -> KResult<Place> {
    tree.walk(
        tree.point("/").unwrap(),
        "",
        path,
        true,
        &|_| Ok(()),
        &|_| Ok(()),
    )
}

#[test]
fn mount_roots_and_dotdot_use_visible_parents() {
    let boot = boot();
    let private = MountNamespace::new(3, 1, &boot);
    for tree in [&*boot.tree.read(), &*private.tree.read()] {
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
    let boot = boot();
    let private = MountNamespace::new(3, 1, &boot);
    for ns in [&boot, &private] {
        let original = ns.tree.read().point("/dev/pts").unwrap();
        let cover = root();
        let visible = mkdir(&*cover, "pts");
        attach(ns, "/dev", &cover, RDONLY).unwrap();
        let (node, _) = walk(&ns.tree.read(), "/dev/pts").unwrap();
        assert_eq!(node.identity(), visible.identity());
        assert_eq!(mount::writable(&*node), Err(Errno::EROFS));
        // The way out leads to the directory below both layers.
        let (up, name) = walk(&ns.tree.read(), "/dev/pts/../..").unwrap();
        assert_eq!(name, "/");
        assert!(Arc::ptr_eq(&up, &ns.tree.read().point("/").unwrap()));
        ns.change(|tree| tree.detach("/dev", false)).unwrap();
        let node = walk(&ns.tree.read(), "/dev/pts").unwrap().0;
        assert!(Arc::ptr_eq(&node, &original));
    }
}

#[test]
fn boot_mounts_are_private_to_the_boot_namespace() {
    let boot = boot();
    let early = MountNamespace::new(3, 1, &boot);
    let base = boot.tree.read().point("/").unwrap();
    mkdir(&*base, "mnt");
    let volume = root();
    let sub = mkdir(&*volume, "sub");
    mkdir(&*sub, "leaf");
    attach(&boot, "/mnt", &volume, 0).unwrap();
    attach(&boot, "/mnt/sub", &root(), 0).unwrap();
    assert!(early.tree.read().point("/mnt").is_none());

    // Names below an open directory cross mounts, and so does "..".
    let tree = boot.tree.read();
    let from = |node: &Arc<dyn Inode>, base: &str, path: &str| {
        tree.walk(node.clone(), base, path, true, &|_| Ok(()), &|_| Ok(()))
            .map(|place| (place.node, place.path))
    };
    let (node, name) = from(&base, "/", "mnt/sub").unwrap();
    assert!(Arc::ptr_eq(&node, &tree.point("/mnt/sub").unwrap()));
    assert_eq!(name, "/mnt/sub");
    let (node, name) = from(&node, "/mnt/sub", "..").unwrap();
    assert_eq!((node.identity(), &*name), (volume.identity(), "/mnt"));
    let (node, name) = from(&node, "/mnt", "..").unwrap();
    assert_eq!((node.identity(), &*name), (base.identity(), "/"));
    assert_eq!(tree.check_change("/", "mnt"), Err(Errno::EBUSY));
    drop(tree);

    // A later namespace starts with these mounts and can drop them.
    let late = MountNamespace::new(4, 1, &boot);
    late.change(|tree| tree.detach("/mnt", true)).unwrap();
    assert!(walk(&late.tree.read(), "/mnt/sub").is_err());
    assert!(walk(&boot.tree.read(), "/mnt/sub").is_ok());
    // One with less privileges cannot.
    let user = MountNamespace::new(5, 9, &boot);
    let detach = |ns: &MountNamespace| ns.change(|tree| tree.detach("/mnt", true));
    assert_eq!(detach(&user), Err(Errno::EBUSY));

    // A failed change leaves no trace.
    let text = boot.tree.read().render(true);
    let result = boot.change(|tree| {
        tree.detach("/mnt/sub", false)?;
        tree.detach("/mnt/sub", false)
    });
    assert_eq!(result, Err(Errno::EINVAL));
    assert_eq!(boot.tree.read().render(true), text);
    assert_eq!(
        boot.change(|tree| tree.pivot("/mnt", "/mnt/sub", &mut String::new())),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        boot.change(|tree| tree.detach("/dev", true)),
        Err(Errno::EBUSY)
    );
}

#[test]
fn recursive_binds_work_in_the_boot_namespace() {
    let boot = boot();
    let base = boot.tree.read().point("/").unwrap();
    mkdir(&*base, "copy");
    let dev = boot.tree.read().point("/dev").unwrap();
    let source = place(&boot.tree.read(), "/dev").unwrap();
    boot.change(|tree| tree.bind("/copy".into(), &base, &source, true))
        .unwrap();
    let tree = boot.tree.read();
    let (pts, _) = walk(&tree, "/copy/pts").unwrap();
    assert!(Arc::ptr_eq(&pts, &tree.point("/dev/pts").unwrap()));
    let (node, name) = walk(&tree, "/copy/pts/..").unwrap();
    assert_eq!((node.identity(), &*name), (dev.identity(), "/copy"));
    let (node, name) = walk(&tree, "/copy/pts/../..").unwrap();
    assert_eq!((node.identity(), &*name), (base.identity(), "/"));
}

#[test]
fn remounts_keep_the_flags_of_a_more_privileged_namespace() {
    let boot = boot();
    let base = boot.tree.read().point("/").unwrap();
    mkdir(&*base, "mnt");
    attach(&boot, "/mnt", &root(), RDONLY).unwrap();
    let user = MountNamespace::new(3, 9, &boot);
    let remount = |ns: &MountNamespace, flags| ns.change(|tree| tree.remount("/mnt", flags));
    assert_eq!(remount(&user, 0), Err(Errno::EPERM));
    remount(&user, RDONLY | mount::NOEXEC).unwrap();
    remount(&user, RDONLY).unwrap();
    let root = user.tree.read().owned("/mnt", 9);
    assert_eq!(root.err(), Some(Errno::EPERM));
    // A bind of the mount is as restricted as the original.
    let source = place(&user.tree.read(), "/mnt").unwrap();
    user.change(|tree| tree.bind("/mnt".into(), &base, &source, false))
        .unwrap();
    assert_eq!(remount(&user, 0), Err(Errno::EPERM));
    remount(&boot, 0).unwrap();
    let (node, _) = walk(&boot.tree.read(), "/mnt").unwrap();
    assert_eq!(mount::writable(&*node), Ok(()));
}

#[test]
fn read_only_mounts_do_not_hide_what_an_inode_is() {
    let boot = boot();
    mkdir(&*boot.tree.read().point("/").unwrap(), "mnt");
    let volume = root();
    let file = volume
        .create("file", Create::root(FileType::File, 0o644))
        .unwrap();
    attach(&boot, "/mnt", &volume, RDONLY).unwrap();
    let (node, _) = walk(&boot.tree.read(), "/mnt/file").unwrap();
    assert_eq!(mount::writable(&*node), Err(Errno::EROFS));
    assert!(node.downcast_ref::<tmpfs::Node>().is_none());
    let below = mount::underlying(&*node);
    assert!(below.downcast_ref::<tmpfs::Node>().is_some());
    assert_eq!(below.identity(), file.identity());
    assert_eq!(node.sync(), Ok(()));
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
        Ok(Link::Object(Opened {
            node: self.0.clone(),
            path: "mnt:[3]".into(),
            mount: None,
        }))
    }
}

#[test]
fn object_link_checks_access_before_follow_and_supports_nofollow() {
    let boot = boot();
    let private = MountNamespace::new(3, 1, &boot);
    let target = root()
        .create("namespace", Create::root(FileType::File, 0o444))
        .unwrap();
    let object: Arc<dyn Inode> = Arc::new(ObjectLink(target.clone()));
    attach(&private, "/absolute", &object, 0).unwrap();
    let tree = private.tree.read();
    let resolve = |follow| {
        tree.walk(
            tree.point("/").unwrap(),
            "",
            "/absolute",
            follow,
            &|_| Ok(()),
            &|_| Err(Errno::EACCES),
        )
    };
    assert_eq!(resolve(true).err(), Some(Errno::EACCES));
    let link = resolve(false).unwrap().node;
    assert!(Arc::ptr_eq(&link, &object));
    assert_eq!(link.read_link().unwrap().text(), "mnt:[3]");
    assert!(Arc::ptr_eq(&walk(&tree, "/absolute").unwrap().0, &target));
    // The mount at the link has nothing to do with the object.
    let found = place(&tree, "/absolute").unwrap();
    assert_eq!((&*found.path, found.mount), ("mnt:[3]", None));
}

/// A link like those in /proc/PID/fd.
fn link_to(dir: &MountNamespace, opened: Opened) {
    struct Descriptor(Opened);
    impl Inode for Descriptor {
        fn metadata(&self) -> KResult<Metadata> {
            Ok(Metadata {
                type_: FileType::SymLink,
                ..self.0.node.metadata()?
            })
        }
        fn read_link(&self) -> KResult<Link<'_>> {
            Ok(Link::Object(self.0.clone()))
        }
    }
    let node: Arc<dyn Inode> = Arc::new(Descriptor(opened));
    attach(dir, "/absolute", &node, 0).unwrap();
}

#[test]
fn links_lead_to_deleted_files_and_their_mount() {
    let boot = boot();
    let base = boot.tree.read().point("/").unwrap();
    mkdir(&*base, "mnt");
    let volume = root();
    let file = volume
        .create("file", Create::root(FileType::File, 0o644))
        .unwrap();
    attach(&boot, "/mnt", &volume, NOEXEC).unwrap();
    let opened = Opened::from(place(&boot.tree.read(), "/mnt/file").unwrap());
    assert!(opened.flag(NOEXEC) && !opened.flag(RDONLY));
    link_to(&boot, opened.clone());
    let text = |name| {
        let tree = boot.tree.read();
        let link = tree.point(name).unwrap();
        let text = link.read_link().unwrap().text().into_owned();
        text
    };
    assert_eq!(text("/absolute"), "/mnt/file");
    volume.unlink("file").unwrap();
    assert_eq!(text("/absolute"), "/mnt/file (deleted)");
    // Another file with the same name is not the one that was opened.
    volume
        .create("file", Create::root(FileType::File, 0o644))
        .unwrap();
    let found = place(&boot.tree.read(), "/absolute").unwrap();
    assert_eq!(found.node.identity(), file.identity());
    assert_eq!((&*found.path, found.mount), ("/mnt/file", opened.mount));
    let below = place(&boot.tree.read(), "/absolute/x");
    assert_eq!(below.err(), Some(Errno::ENOTDIR));

    // The present flags of the mount count, also in another namespace.
    let user = MountNamespace::new(3, 9, &boot);
    user.change(|tree| tree.remount("/mnt", RDONLY | NOEXEC))
        .unwrap();
    let found = place(&user.tree.read(), "/absolute").unwrap();
    assert_eq!(mount::writable(&*found.node), Err(Errno::EROFS));
    let found = place(&boot.tree.read(), "/absolute").unwrap();
    assert_eq!(mount::writable(&*found.node), Ok(()));
    // Without the mount its last flags stay.
    boot.change(|tree| tree.detach("/mnt", true)).unwrap();
    let found = place(&boot.tree.read(), "/absolute").unwrap();
    assert_eq!(found.mount, opened.mount);
    assert_eq!(found.node.identity(), file.identity());
    let source = place(&boot.tree.read(), "/absolute").unwrap();
    assert_eq!(
        boot.change(|tree| tree.bind("/mnt".into(), &base, &source, false)),
        Err(Errno::EINVAL)
    );
}

#[test]
fn links_to_directories_respect_the_mounts_of_a_private_tree() {
    let boot = boot();
    let base = boot.tree.read().point("/").unwrap();
    let dir = mkdir(&*base, "dir");
    mkdir(&*dir, "sub");
    let opened = Opened::from(place(&boot.tree.read(), "/dir").unwrap());
    link_to(&boot, opened.clone());
    let private = MountNamespace::new(3, 1, &boot);
    let cover = root();
    attach(&private, "/dir/sub", &cover, RDONLY).unwrap();
    // Below the directory there is what the caller has mounted there.
    for (ns, expected) in [(&private, &cover), (&boot, &dir.find("sub").unwrap())] {
        let (node, name) = walk(&ns.tree.read(), "/absolute/sub").unwrap();
        assert_eq!((node.identity(), &*name), (expected.identity(), "/dir/sub"));
        let (node, name) = walk(&ns.tree.read(), "/absolute/sub/..").unwrap();
        assert_eq!((node.identity(), &*name), (dir.identity(), "/dir"));
    }
    // A bind over the directory hides it in the private tree.
    attach(&private, "/dir", &root(), 0).unwrap();
    assert_eq!(
        walk(&private.tree.read(), "/absolute").err(),
        Some(Errno::ENOENT)
    );
    assert!(walk(&boot.tree.read(), "/absolute").is_ok());
    // A link that leads back to itself has an end.
    base.rename("dir", &base, "moved").unwrap();
    base.create("dir", Create::symlink("/absolute", 0, 0))
        .unwrap();
    let late = MountNamespace::new(4, 1, &boot);
    assert_eq!(
        walk(&late.tree.read(), "/absolute").err(),
        Some(Errno::ELOOP)
    );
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
        time: Some(Timestamp::default()),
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
    let attrs = Create {
        time: Some(Timestamp::default()),
        ..Create::root(FileType::File, 0o6755)
    };
    let file = dir.create("shared", attrs).unwrap();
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
