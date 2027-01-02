//! A private loopback interface, socket sets, and port space. A socket keeps
//! its original namespace even after an unshare or SCM_RIGHTS transfer.
use super::{Handle, Mutex, Network, SocketSets, PORT_IN_USE, SOCKET_SET};
use crate::{
    drivers::{intel_e1000::NetworkDriver, loopback::Loopback, NETWORK_DRIVERS},
    error::{Errno, KResult},
};
use alloc::{
    collections::BTreeSet,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::time::Duration;
use smoltcp::iface::SocketSet;

type Closing = Mutex<Vec<(Handle, Duration)>>;
static ACTIVE: Mutex<Vec<Weak<Private>>> = Mutex::new(Vec::new());
static CLOSING: Closing = Mutex::new(Vec::new());

struct Private {
    id: u64,
    owner: u64,
    driver: Arc<Loopback>,
    sets: Arc<Mutex<SocketSets>>,
    ports: Mutex<BTreeSet<u16>>,
    closing: Closing,
}

#[derive(Clone, Default)]
pub struct NetNamespace(Option<Arc<Private>>);

impl NetNamespace {
    pub fn new(id: u64, owner: u64) -> Self {
        let sets = Arc::new(Mutex::new(SocketSets(core::array::from_fn(|_| {
            SocketSet::new(Vec::new())
        }))));
        let ns = Arc::new(Private {
            id,
            owner,
            driver: Arc::new(Loopback::private(sets.clone())),
            sets,
            ports: Mutex::new(BTreeSet::new()),
            closing: Mutex::new(Vec::new()),
        });
        ACTIVE.lock().push(Arc::downgrade(&ns));
        Self(Some(ns))
    }
    pub fn id(&self) -> u64 {
        self.0.as_ref().map_or(3, |s| s.id)
    }
    /// The user namespace whose administrator can configure it.
    pub fn owner(&self) -> u64 {
        self.0.as_ref().map_or(1, |s| s.owner)
    }
    pub fn isolated(&self) -> bool {
        self.0.is_some()
    }
    pub fn devices(&self) -> Vec<Arc<dyn NetworkDriver>> {
        match &self.0 {
            None => NETWORK_DRIVERS.read().clone(),
            Some(ns) => alloc::vec![ns.driver.clone() as Arc<dyn NetworkDriver>],
        }
    }
    pub(super) fn configure(&self, addr: bool, up: bool) -> KResult<()> {
        let ns = self.0.as_ref().ok_or(Errno::EPERM)?;
        let t = crate::process::thread::current()?;
        if t.parent.lock().creds.user_namespace_id() != ns.owner
            || t.inner.lock().caps.effective & crate::process::capabilities::NET_ADMIN == 0
        {
            return Err(Errno::EPERM);
        }
        if addr {
            ns.driver.assign_loopback()
        } else {
            ns.driver.set_up(up);
            Ok(())
        }
    }
    pub(super) fn driver(&self, net: Network) -> KResult<Arc<dyn NetworkDriver>> {
        match &self.0 {
            None => net.driver(),
            Some(ns)
                if net == Network::Loopback
                    && ns.driver.link_up()
                    && ns.driver.ipv4_addr().is_some() =>
            {
                Ok(ns.driver.clone())
            }
            _ => Err(Errno::ENETUNREACH),
        }
    }
    pub(super) fn sets(&self) -> &Mutex<SocketSets> {
        self.0.as_ref().map_or(&*SOCKET_SET, |s| &*s.sets)
    }
    pub(super) fn ports(&self) -> &Mutex<BTreeSet<u16>> {
        self.0.as_ref().map_or(&PORT_IN_USE, |s| &s.ports)
    }
    pub(super) fn closing(&self) -> &Closing {
        self.0.as_ref().map_or(&CLOSING, |s| &s.closing)
    }
}

pub(super) fn poll() {
    let mut list = ACTIVE.lock();
    list.retain(|weak| {
        if let Some(ns) = weak.upgrade() {
            ns.driver.poll();
            super::tcp::reap(&NetNamespace(Some(ns)));
            true
        } else {
            false
        }
    });
}

impl core::fmt::Debug for NetNamespace {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NetNamespace").field(&self.id()).finish()
    }
}
