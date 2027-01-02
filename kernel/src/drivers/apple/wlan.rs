//! The network interface of the N1. It cannot join a network yet.
use crate::{
    drivers::{
        network::{NetworkDriver, Statistics},
        Driver, Type, NETWORK_DRIVERS, NETWORK_UUID,
    },
    error::{Errno, KResult},
    fs::proc,
    function, kinfo,
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use smoltcp::{
    iface::SocketHandle,
    wire::{EthernetAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address},
};

pub struct Interface {
    address: [u8; 6],
    /// The radio works.
    up: AtomicBool,
}

impl Interface {
    /// Show the interface to the system. It stays there from now on.
    pub fn register(address: [u8; 6]) -> Arc<Self> {
        let interface = Arc::new(Self {
            address,
            up: AtomicBool::new(false),
        });
        NETWORK_DRIVERS.update(|current| {
            let mut next = current.clone();
            next.push(interface.clone());
            next
        });
        proc::add_interface(&*interface);
        let address = EthernetAddress(address);
        kinfo!("n1: {} has the address {address}", interface.name());
        interface
    }

    pub fn set_up(&self, up: bool) {
        self.up.store(up, Ordering::Relaxed);
    }
}

impl Driver for Interface {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        false
    }

    fn ty(&self) -> Type {
        Type::Net
    }

    fn uuid(&self) -> &'static str {
        NETWORK_UUID
    }
}

impl NetworkDriver for Interface {
    fn flags(&self) -> u16 {
        // IFF_BROADCAST and IFF_UP.
        2 | u16::from(self.up.load(Ordering::Relaxed))
    }

    fn mac_addr(&self) -> Vec<u8> {
        self.address.to_vec()
    }

    fn ipv4_addr(&self) -> Option<Ipv4Address> {
        None
    }

    fn name(&self) -> &str {
        "wlan0"
    }

    fn statistics(&self) -> Statistics {
        Statistics::default()
    }

    fn link_up(&self) -> bool {
        false
    }

    fn routed(&self) -> bool {
        false
    }

    fn send(&self, _buf: &[u8]) -> KResult<usize> {
        Err(Errno::ENETDOWN)
    }

    /// The task in wifi.rs does this.
    fn poll(&self) {}

    fn connect(
        &self,
        _addr: IpEndpoint,
        _local: IpListenEndpoint,
        _socket_handle: SocketHandle,
    ) -> KResult<()> {
        Err(Errno::ENETUNREACH)
    }

    fn ip_addrs(&self) -> Vec<IpCidr> {
        Vec::new()
    }
}
