//! Fixed process identity for kernel sockets created by a host test.
pub use crate::scheduler;
#[path = "../../kernel/src/process/poller.rs"]
pub mod poller;
pub mod capabilities {
    pub const NET_ADMIN: u64 = 1 << 12;
}
pub mod thread {
    pub fn pipe_wait() {}
    use crate::{error::KResult, net::NetNamespace};
    use spin::Mutex;
    pub struct Ids {
        pub effective: u32,
    }
    pub struct Credentials {
        pub uid: Ids,
        pub gid: Ids,
        pub net_ns: NetNamespace,
    }
    impl Credentials {
        pub fn user_namespace_id(&self) -> u64 {
            1
        }
    }
    pub struct Process {
        pub process_id: u64,
        pub creds: Credentials,
    }
    pub struct Caps {
        pub effective: u64,
    }
    pub struct Inner {
        pub caps: Caps,
    }
    pub struct Thread {
        pub parent: Mutex<Process>,
        pub inner: Mutex<Inner>,
    }
    pub fn current() -> KResult<Thread> {
        Ok(Thread {
            parent: Mutex::new(Process {
                process_id: 42,
                creds: Credentials {
                    uid: Ids { effective: 1000 },
                    gid: Ids { effective: 1000 },
                    net_ns: NetNamespace::default(),
                },
            }),
            inner: Mutex::new(Inner {
                caps: Caps { effective: 0 },
            }),
        })
    }
}
