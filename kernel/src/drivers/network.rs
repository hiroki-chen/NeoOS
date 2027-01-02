//! Network driver contract shared by the hardware and loopback devices.
use crate::{drivers::Driver, error::KResult, net::Network};
use alloc::vec::Vec;
use smoltcp::{
    iface::SocketHandle,
    wire::{IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address},
};

#[derive(Default, Clone, Copy)]
pub struct Statistics {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub tx_queue_len: usize,
}

pub trait NetworkDriver: Driver {
    fn network(&self) -> Network {
        Network::Ethernet
    }
    fn flags(&self) -> u16 {
        // IFF_UP, IFF_LOOPBACK or IFF_BROADCAST, and IFF_RUNNING.
        let kind = if self.network() == Network::Loopback {
            8
        } else {
            2
        };
        1 | kind | if self.link_up() { 0x40 } else { 0 }
    }
    fn hardware_type(&self) -> u16 {
        if self.network() == Network::Loopback {
            772
        } else {
            1
        }
    }
    fn mtu(&self) -> u32 {
        if self.network() == Network::Loopback {
            65535
        } else {
            crate::net::IP_MTU as u32
        }
    }
    /// Returns the MAC address of this network interface.
    fn mac_addr(&self) -> Vec<u8>;

    /// Returns the IPV4 address.
    fn ipv4_addr(&self) -> Option<Ipv4Address>;

    /// Returns the interface name.
    fn name(&self) -> &str;

    fn statistics(&self) -> Statistics;

    fn link_up(&self) -> bool;

    /// Whether this interface can carry traffic once its link is up. Sockets
    /// ignore the others.
    fn routed(&self) -> bool {
        true
    }

    /// Sends a buffer via this interface.
    fn send(&self, buf: &[u8]) -> KResult<usize>;

    /// Polls this interface.
    fn poll(&self);

    /// Connects to the tcp socket.
    fn connect(
        &self,
        addr: IpEndpoint,
        local: IpListenEndpoint,
        socket_handle: SocketHandle,
    ) -> KResult<()>;

    /// Gets the ip address of the interface.
    fn ip_addrs(&self) -> Vec<IpCidr>;
}
