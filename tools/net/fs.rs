//! Minimal descriptor types needed by the socket and pipe tests.
pub(crate) use crate::pipe;
use std::sync::atomic::AtomicU64;
pub static INODE_COUNT: AtomicU64 = AtomicU64::new(1);

pub mod epoll {
    pub type Description = std::sync::Weak<dyn Send + Sync>;
    pub trait EdgeSource: Send + Sync {
        fn edge(&self, mask: u16) -> (u16, u64);
        fn subscribe(&self, events: u16, poller: &crate::process::poller::Poller);
    }
}

pub mod file {
    #[derive(Clone, Debug)]
    pub struct FileObject(pub std::sync::Arc<()>);
}

pub mod proc {
    pub fn mount_id(_: usize) -> Option<u64> {
        None
    }
}

#[path = "../../kernel/src/fs/eventfd.rs"]
pub mod eventfd;
