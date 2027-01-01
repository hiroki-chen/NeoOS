//! Build a fresh NeoOS SFS volume with a single static /init.
//! Usage: mksfs OUTPUT INIT [MIB], 10 GiB by default.
extern crate alloc;

use rcore_fs::vfs::{FileSystem, FileType};
use std::{
    env, fs,
    sync::{Arc, Mutex},
};

#[allow(dead_code)]
#[path = "../../kernel/src/fs/sfs/mod.rs"]
mod sfs;

fn main() {
    let mut args = env::args_os().skip(1);
    let path = args.next().expect("expected output path");
    let init = fs::read(args.next().expect("expected init ELF")).expect("read init");
    let mib = args.next().map_or(10 << 10, |size| {
        let size = size.to_str().and_then(|s| s.parse::<usize>().ok());
        size.expect("expected the volume size in MiB")
    });
    let bytes = mib << 20;
    let file = fs::File::create_new(path).expect("create new disk");
    file.set_len(bytes as u64).expect("size disk");
    let fs = sfs::SimpleFileSystem::create(Arc::new(Mutex::new(file)), bytes).expect("create SFS");
    let root = fs.root_inode();
    for (name, mode, data) in [
        ("init", 0o755, init.as_slice()),
        ("motd", 0o644, b"Welcome to NeoOS on AArch64!\n".as_slice()),
    ] {
        let inode = root
            .create(name, FileType::File, mode)
            .expect("create file");
        assert_eq!(inode.write_at(0, data).unwrap(), data.len());
    }
    fs.sync().expect("sync SFS");
}
