//! Read-only Linux network interface queries (x86-64 ifreq/ifconf layout).
use crate::{
    error::{Errno, KResult},
    process::thread::Thread,
    sys::AF_INET,
};
use smoltcp::wire::IpCidr;

const IFNAMSIZ: usize = 16;
type IfReq = [u8; 40];

const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFCONF: u32 = 0x8912;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCGIFDSTADDR: u32 = 0x8917;
const SIOCGIFBRDADDR: u32 = 0x8919;
const SIOCGIFNETMASK: u32 = 0x891b;
const SIOCGIFMETRIC: u32 = 0x891d;
const SIOCGIFMTU: u32 = 0x8921;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCGIFINDEX: u32 = 0x8933;
const SIOCGIFTXQLEN: u32 = 0x8942;
const SIOCGIFMAP: u32 = 0x8970;

fn name(req: &mut IfReq, value: &str) {
    let n = value.len().min(IFNAMSIZ - 1);
    req[..n].copy_from_slice(&value.as_bytes()[..n]);
}

fn sockaddr(req: &mut IfReq, ip: [u8; 4]) {
    req[16..18].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    req[20..24].copy_from_slice(&ip);
}

fn list(thread: &Thread, arg: u64) -> KResult<usize> {
    let user = thread.vm().lock().get_slice::<[u8; 16]>(arg, 1)?;
    let conf = user[0];
    let capacity = i32::from_ne_bytes(conf[..4].try_into().unwrap());
    let ptr = u64::from_ne_bytes(conf[8..].try_into().unwrap());
    if capacity < 0 {
        return Err(Errno::EINVAL);
    }
    let mut len = 0;
    // Copy the handles before touching user memory, which may fault.
    let devices = thread.parent.lock().creds.net_ns.devices();
    for dev in devices {
        for IpCidr::Ipv4(addr) in dev.ip_addrs() {
            if ptr != 0 {
                if len + size_of::<IfReq>() > capacity as usize {
                    break;
                }
                let mut req = [0; 40];
                name(&mut req, dev.name());
                sockaddr(&mut req, addr.address().0);
                super::write_user_record(
                    thread,
                    ptr.checked_add(len as u64).ok_or(Errno::EFAULT)?,
                    req,
                )?;
            }
            len += size_of::<IfReq>();
        }
    }
    super::write_user_record(thread, arg, len as i32)
}

pub(super) fn ioctl(thread: &Thread, cmd: u32, arg: u64) -> KResult<usize> {
    match cmd {
        SIOCGIFCONF => return list(thread, arg),
        SIOCGIFNAME | SIOCGIFFLAGS | SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFBRDADDR
        | SIOCGIFNETMASK | SIOCGIFMETRIC | SIOCGIFMTU | SIOCGIFHWADDR | SIOCGIFINDEX
        | SIOCGIFTXQLEN | SIOCGIFMAP => {}
        _ => return Err(Errno::ENOTTY),
    }
    let src = thread.vm().lock().get_slice::<IfReq>(arg, 1)?;
    let input = src[0];
    let end = input[..IFNAMSIZ]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(IFNAMSIZ);
    let index = u32::from_ne_bytes(input[16..20].try_into().unwrap()) as usize;
    let devices = thread.parent.lock().creds.net_ns.devices();
    let (i, dev) = devices
        .iter()
        .enumerate()
        .find(|(i, dev)| {
            if cmd == SIOCGIFNAME {
                i + 1 == index
            } else {
                dev.name().as_bytes() == &input[..end]
            }
        })
        .ok_or(Errno::ENODEV)?;
    let mut req: IfReq = [0; 40];
    name(&mut req, dev.name());
    match cmd {
        SIOCGIFFLAGS => {
            let flags = dev.flags();
            req[16..18].copy_from_slice(&flags.to_ne_bytes());
        }
        SIOCGIFHWADDR => {
            req[16..18].copy_from_slice(&dev.hardware_type().to_ne_bytes());
            req[18..24].copy_from_slice(&dev.mac_addr());
        }
        SIOCGIFMTU => req[16..20].copy_from_slice(&dev.mtu().to_ne_bytes()),
        SIOCGIFTXQLEN => {
            req[16..20].copy_from_slice(&(dev.statistics().tx_queue_len as i32).to_ne_bytes())
        }
        SIOCGIFNAME | SIOCGIFINDEX => req[16..20].copy_from_slice(&((i + 1) as i32).to_ne_bytes()),
        SIOCGIFMETRIC | SIOCGIFMAP => {}
        _ => {
            let IpCidr::Ipv4(addr) = dev
                .ip_addrs()
                .first()
                .copied()
                .ok_or(Errno::EADDRNOTAVAIL)?;
            let ip = match cmd {
                SIOCGIFNETMASK => addr.netmask(),
                SIOCGIFBRDADDR if dev.network() == crate::net::Network::Loopback => {
                    smoltcp::wire::Ipv4Address::UNSPECIFIED
                }
                SIOCGIFBRDADDR => addr.broadcast().ok_or(Errno::EADDRNOTAVAIL)?,
                _ => addr.address(),
            };
            sockaddr(&mut req, ip.0);
        }
    }
    drop(devices);
    super::write_user_record(thread, arg, req)
}
