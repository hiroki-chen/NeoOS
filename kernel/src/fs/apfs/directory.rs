//! Maintain both lookup directions under the volume's existing map lock.
//! The reverse index contains only persistent names. A checkpoint can find
//! all names of a dirty inode even if its original hard link was removed.
use super::meta::{DrecFlags, JDrecHashedKey, JDrecVal};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
};
use core::{ffi::CStr, ops::Deref};

#[derive(Default, Debug)]
pub struct DirRecordMap {
    entries: BTreeMap<JDrecHashedKey, JDrecVal>,
    index: Index,
}

#[derive(Default, Debug)]
struct Index {
    names: BTreeSet<(u64, u64, Box<str>)>,
    children: BTreeMap<u64, i32>,
    dirs: u64,
    special: u64,
}

// No DerefMut. Mount, replay and live changes must all use the same
// insert/remove operations, including a rename overwriting a destination.
impl Deref for DirRecordMap {
    type Target = BTreeMap<JDrecHashedKey, JDrecVal>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl DirRecordMap {
    pub(super) fn ensure_dot(&mut self, key: JDrecHashedKey, value: impl FnOnce() -> JDrecVal) {
        debug_assert!(matches!(
            CStr::from_bytes_until_nul(&key.name).unwrap().to_bytes(),
            b"." | b".."
        ));
        self.entries.entry(key).or_insert_with(value);
    }

    pub(super) fn insert(&mut self, key: JDrecHashedKey, value: JDrecVal) {
        let entry = self.entries.entry(key);
        if cfg!(feature = "apfs_write") {
            if let alloc::collections::btree_map::Entry::Occupied(old) = &entry {
                self.index.update(old.key(), old.get(), false);
            }
            self.index.update(entry.key(), &value, true);
        }
        entry.insert_entry(value);
    }

    pub(super) fn remove(&mut self, key: &JDrecHashedKey) {
        if let Some(value) = self.entries.remove(key) {
            if cfg!(feature = "apfs_write") {
                self.index.update(key, &value, false);
            }
        }
    }

    pub(super) fn names(&self, id: u64) -> impl Iterator<Item = (u64, &str)> {
        // APFS object IDs have 60 bits. The lower and upper bound use
        // empty strings, which require no heap allocation.
        self.index
            .names
            .range((id, 0, Box::default())..(id + 1, 0, Box::default()))
            .map(|(_, parent, name)| (*parent, name.as_ref()))
    }

    pub(super) fn children(&self, parent: u64) -> i32 {
        self.index.children.get(&parent).copied().unwrap_or(0)
    }

    pub(super) fn counts(&self) -> (u64, u64) {
        (self.index.dirs, self.index.special)
    }
}

impl Index {
    fn update(&mut self, key: &JDrecHashedKey, value: &JDrecVal, add: bool) {
        // Both the on-disk parser and VFS validate names before insertion.
        let name = CStr::from_bytes_until_nul(&key.name)
            .unwrap()
            .to_str()
            .unwrap();
        if matches!(name, "." | "..") {
            return;
        }
        let parent = key.hdr.get_oid();
        let id = value.file_id;
        let link = (id, parent, Box::from(name));
        if add {
            self.names.insert(link);
            *self.children.entry(parent).or_default() += 1;
        } else {
            self.names.remove(&link);
            let count = self.children.get_mut(&parent).unwrap();
            *count -= 1;
            if *count == 0 {
                self.children.remove(&parent);
            }
        }
        let count = match DrecFlags::from_bits(value.flags) {
            Some(DrecFlags::DT_DIR) if id >= 16 => &mut self.dirs,
            Some(DrecFlags::DT_FIFO | DrecFlags::DT_SOCK) => &mut self.special,
            _ => return,
        };
        if add {
            *count += 1;
        } else {
            *count -= 1;
        }
    }
}
