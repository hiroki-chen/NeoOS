//! Copy a directory into a fresh NeoOS SFS volume. Everything belongs to
//! root. Hard links stay links.
//! Usage: mksfs OUTPUT DIRECTORY MIB
extern crate alloc;

use rcore_fs::vfs::{FileSystem, FileType, INode};
use std::{
    collections::HashMap,
    env, fs,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
    sync::{Arc, Mutex},
};

#[allow(dead_code)]
#[path = "../../kernel/src/fs/sfs/mod.rs"]
mod sfs;

/// The copies of files with several links, by device and inode number.
type Links = HashMap<(u64, u64), Arc<dyn INode>>;

fn copy(source: &Path, target: &Arc<dyn INode>, links: &mut Links) {
    let mut entries: Vec<_> = fs::read_dir(source)
        .and_then(Iterator::collect)
        .unwrap_or_else(|e| panic!("list {}: {e}", source.display()));
    // The same input always gives the same image.
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_str().expect("file name is not UTF-8");
        let meta = path.symlink_metadata().expect("read metadata");
        let mode = meta.mode() & 0o7777;
        let create = |kind| {
            target
                .create(name, kind, mode)
                .unwrap_or_else(|e| panic!("create {}: {e}", path.display()))
        };
        let write = |inode: &Arc<dyn INode>, data: &[u8]| {
            assert_eq!(inode.write_at(0, data).expect("write file"), data.len());
        };
        if meta.is_dir() {
            copy(&path, &create(FileType::Dir), links);
        } else if meta.is_symlink() {
            let link = fs::read_link(&path).expect("read link");
            write(&create(FileType::SymLink), link.as_os_str().as_bytes());
        } else if let Some(inode) = links.get(&(meta.dev(), meta.ino())) {
            target.link(name, inode).expect("link file");
        } else {
            assert!(meta.is_file(), "cannot copy {}", path.display());
            let inode = create(FileType::File);
            write(&inode, &fs::read(&path).expect("read file"));
            if meta.nlink() > 1 {
                links.insert((meta.dev(), meta.ino()), inode);
            }
        }
    }
}

fn main() {
    let mut args = env::args_os().skip(1);
    let output = args.next().expect("expected output path");
    let source = args.next().expect("expected source directory");
    let mib = args
        .next()
        .and_then(|size| size.to_str()?.parse::<usize>().ok());
    let bytes = mib.expect("expected the volume size in MiB") << 20;
    let file = fs::File::create_new(output).expect("create new disk");
    file.set_len(bytes as u64).expect("size disk");
    let fs = sfs::SimpleFileSystem::create(Arc::new(Mutex::new(file)), bytes).expect("create SFS");
    copy(Path::new(&source), &fs.root_inode(), &mut HashMap::new());
    fs.sync().expect("sync SFS");
}
