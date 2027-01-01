//! An IP-only interface. No hardware, Ethernet headers, or ARP are involved.
use super::{
    intel_e1000::{NetworkDriver, Statistics},
    Driver, Type, NETWORK_UUID,
};
use crate::{
    arch::interrupt::timer::tick_microsecond,
    error::{Errno, KResult},
    net::{Network, SocketSets, SOCKET_SET},
    sync::mutex::SpinLock,
};
use alloc::{vec, vec::Vec};
use smoltcp::{
    iface::{Config, Interface, Route, SocketHandle},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::Socket,
    time::Instant,
    wire::{IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address},
};

const IP: Ipv4Address = Ipv4Address([127, 0, 0, 1]);
const PREFIX: IpCidr = IpCidr::Ipv4(smoltcp::wire::Ipv4Cidr::new(IP, 8));

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
pub(crate) struct Loopback {
    state: SpinLock<(Interface, DeviceWithStats)>,
    private: Option<Arc<SpinLock<SocketSets>>>,
    up: AtomicBool,
    assigned: AtomicBool,
}

struct DeviceWithStats {
    device: phy::Loopback,
    stats: Statistics,
}

struct Rx<'a, T>(T, &'a mut Statistics);

impl<T: phy::RxToken> phy::RxToken for Rx<'_, T> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, f: F) -> R {
        self.0.consume(|bytes| {
            // Every emitted packet is delivered to this same interface.
            self.1.rx_packets += 1;
            self.1.tx_packets += 1;
            self.1.rx_bytes += bytes.len() as u64;
            self.1.tx_bytes += bytes.len() as u64;
            f(bytes)
        })
    }
}

impl Device for DeviceWithStats {
    type RxToken<'a> = Rx<'a, <phy::Loopback as Device>::RxToken<'a>>;
    type TxToken<'a> = <phy::Loopback as Device>::TxToken<'a>;
    fn receive(&mut self, now: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let (rx, tx) = self.device.receive(now)?;
        Some((Rx(rx, &mut self.stats), tx))
    }
    fn transmit(&mut self, now: Instant) -> Option<Self::TxToken<'_>> {
        self.device.transmit(now)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        self.device.capabilities()
    }
}

impl Loopback {
    pub(super) fn new() -> Self {
        let mut device = DeviceWithStats {
            device: phy::Loopback::new(Medium::Ip),
            stats: Statistics::default(),
        };
        let mut config = Config::new();
        config.random_seed = crate::random::next_u64();
        let mut iface = Interface::new(config, &mut device);
        iface.update_ip_addrs(|ips| ips.push(PREFIX).unwrap());
        // Accept aliases throughout 127/8, but no other destinations.
        iface.routes_mut().update(|routes| {
            routes
                .push(Route {
                    cidr: PREFIX,
                    ..Route::new_ipv4_gateway(IP)
                })
                .unwrap()
        });
        iface.set_any_ip(true);
        Self {
            state: SpinLock::new((iface, device)),
            private: None,
            up: AtomicBool::new(true),
            assigned: AtomicBool::new(true),
        }
    }
    pub(crate) fn private(sets: Arc<SpinLock<SocketSets>>) -> Self {
        Self {
            private: Some(sets),
            up: AtomicBool::new(false),
            assigned: AtomicBool::new(false),
            ..Self::new()
        }
    }
    fn sockets(&self) -> &SpinLock<SocketSets> {
        self.private.as_deref().unwrap_or(&*SOCKET_SET)
    }
    pub(crate) fn assign_loopback(&self) -> KResult<()> {
        if self.assigned.swap(true, Ordering::AcqRel) {
            Err(Errno::EEXIST)
        } else {
            Ok(())
        }
    }
    pub(crate) fn set_up(&self, up: bool) {
        self.up.store(up, Ordering::Release);
    }
}

impl Driver for Loopback {
    fn dispatch(&self, _: Option<u64>) -> bool {
        false
    }
    fn ty(&self) -> Type {
        Type::Net
    }
    fn uuid(&self) -> &'static str {
        NETWORK_UUID
    }
}

impl NetworkDriver for Loopback {
    fn network(&self) -> Network {
        Network::Loopback
    }
    fn mac_addr(&self) -> Vec<u8> {
        vec![0; 6]
    }
    fn ipv4_addr(&self) -> Option<Ipv4Address> {
        self.assigned.load(Ordering::Acquire).then_some(IP)
    }
    fn name(&self) -> &str {
        "lo"
    }
    fn flags(&self) -> u16 {
        if self.link_up() {
            0x49
        } else {
            8
        }
    }
    fn link_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }
    fn statistics(&self) -> Statistics {
        self.state.lock().1.stats
    }
    fn send(&self, _: &[u8]) -> KResult<usize> {
        Err(Errno::EOPNOTSUPP)
    }
    fn poll(&self) {
        if !self.link_up() || self.ipv4_addr().is_none() {
            return;
        }
        let (iface, device) = &mut *self.state.lock();
        let now = Instant::from_micros(tick_microsecond().as_micros() as i64);
        iface.poll(now, device, self.sockets().lock().stack(Network::Loopback));
    }
    fn connect(
        &self,
        addr: IpEndpoint,
        local: IpListenEndpoint,
        handle: SocketHandle,
    ) -> KResult<()> {
        let mut state = self.state.lock();
        let mut sets = self.sockets().lock();
        let s = sets.stack(Network::Loopback).get_mut::<Socket>(handle);
        s.connect(state.0.context(), addr, local)
            .map_err(|_| Errno::EADDRNOTAVAIL)
    }
    fn ip_addrs(&self) -> Vec<IpCidr> {
        if self.ipv4_addr().is_some() {
            vec![PREFIX]
        } else {
            Vec::new()
        }
    }
}
