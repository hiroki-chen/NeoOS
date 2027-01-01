//! Host Ethernet fixture. Private namespaces use the kernel loopback driver.
use crate::{
    error::{Errno, KResult},
    net::Network,
    sync::RcuLock,
};
use smoltcp::{
    iface::{Interface, SocketHandle},
    wire::{IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address},
};
use std::sync::{Arc, Mutex};

#[path = "../../kernel/src/drivers/intel_e1000/interface.rs"]
mod interface;
#[path = "../../kernel/src/drivers/loopback.rs"]
pub mod loopback;

pub mod intel_e1000 {
    pub use super::interface::NetworkDriver;
    pub use crate::e1000::Statistics;
}
use intel_e1000::{NetworkDriver, Statistics};
pub mod isomorphic_drivers {
    pub use crate::provider;
    pub mod net {
        pub mod ethernet {
            pub use crate::structs;
        }
    }
}
pub const NETWORK_UUID: &str = "test-network";
pub enum Type {
    Net,
}
pub trait Driver: Send + Sync {
    fn dispatch(&self, _: Option<u64>) -> bool;
    fn ty(&self) -> Type;
    fn uuid(&self) -> &'static str;
}

pub struct Ethernet(pub Mutex<Interface>);
lazy_static::lazy_static! {
    pub static ref NETWORK_DRIVERS: RcuLock<Vec<Arc<dyn NetworkDriver>>> =
        RcuLock::new(Vec::new());
}
impl Driver for Ethernet {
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
impl NetworkDriver for Ethernet {
    fn name(&self) -> &str {
        "eth0"
    }
    fn statistics(&self) -> Statistics {
        Statistics::default()
    }
    fn link_up(&self) -> bool {
        true
    }
    fn mac_addr(&self) -> Vec<u8> {
        vec![2, 0, 0, 0, 0, 1]
    }
    fn ipv4_addr(&self) -> Option<Ipv4Address> {
        self.0.lock().unwrap().ipv4_addr()
    }
    fn ip_addrs(&self) -> Vec<IpCidr> {
        self.0.lock().unwrap().ip_addrs().to_vec()
    }
    fn send(&self, _: &[u8]) -> KResult<usize> {
        Err(Errno::EOPNOTSUPP)
    }
    // The fixture advances its clock and polls explicitly.
    fn poll(&self) {}
    fn connect(
        &self,
        remote: IpEndpoint,
        local: IpListenEndpoint,
        handle: SocketHandle,
    ) -> KResult<()> {
        let mut iface = self.0.lock().unwrap();
        crate::net::SOCKET_SET
            .lock()
            .stack(Network::Ethernet)
            .get_mut::<smoltcp::socket::tcp::Socket>(handle)
            .connect(iface.context(), remote, local)
            .map_err(|_| Errno::EINVAL)
    }
}
