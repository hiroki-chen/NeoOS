//! Host regression tests for the kernel code. Substitute an IRQ flag, local
//! clock and in-memory DMA pages for privileged hardware operations.
#![allow(dead_code, unused_variables, unused_imports, unexpected_cfgs)]
extern crate alloc;
macro_rules! kdebug {
    ($($arg:tt)*) => {};
}
macro_rules! kwarn {
    ($($arg:tt)*) => {};
}

#[path = "../../kernel/src/error.rs"]
mod error;
#[path = "../../kernel/src/sync/mutex.rs"]
pub mod mutex;
#[path = "../../kernel/src/fs/pipe.rs"]
mod pipe;
mod pipe_tests;
#[path = "../../kernel/src/sys/mod.rs"]
mod sys;
mod unix_tests;
mod sync {
    pub use crate::mutex;
}
#[path = "../../kernel/src/process/scheduler.rs"]
pub mod scheduler;
mod process {
    pub use crate::scheduler;
}
mod thread {
    #[derive(Clone, Copy)]
    pub enum ThreadState {
        RUNNING,
        WAITING,
        SLEEPING,
    }
}
#[path = "../../kernel/src/net/mod.rs"]
mod net;
#[path = "../../kernel/src/drivers/isomorphic_drivers/provider.rs"]
pub mod provider;
#[path = "../../kernel/src/drivers/isomorphic_drivers/net/ethernet/structs.rs"]
pub mod structs;
mod e1000 {
    include!("../../kernel/src/drivers/isomorphic_drivers/net/ethernet/intel/e1000.rs");

    struct Dma;
    impl Provider for Dma {
        const PAGE_SIZE: usize = 4096;
        fn alloc_dma(n: usize) -> (usize, usize) {
            let addr = Box::into_raw(vec![0u8; n].into_boxed_slice()) as *mut u8 as usize;
            (addr, addr)
        }
        fn dealloc_dma(addr: usize, n: usize) {
            unsafe {
                drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                    addr as *mut u8,
                    n,
                )));
            }
        }
    }

    #[test]
    fn frames_and_ring_wrap() {
        let mmio = vec![0u32; 0x20000 / 4].leak();
        let mut nic = E1000::<Dma>::new(
            mmio.as_mut_ptr() as usize,
            0x20000,
            EthernetAddress::default(),
        );
        for (idx, val) in [0, 1, 2, 3, 4, 5, 6].into_iter().enumerate() {
            unsafe {
                core::ptr::write_bytes(nic.recv_buffers[idx] as *mut u8, val, 64);
            }
            nic.recv_queue[idx].len = 64;
            nic.recv_queue[idx].status = 3;
        }
        nic.recv_queue[3].error = 1;
        nic.recv_queue[4].len = 4097;
        nic.recv_queue[5].status = 1; // incomplete frame
        assert_eq!(nic.receive(), Some(vec![1; 64]));
        assert_eq!(nic.receive(), Some(vec![2; 64]));
        assert_eq!(nic.receive(), None);
        assert_eq!(nic.registers[E1000_RDT].read(), 6);
        nic.registers[E1000_RDT].write(nic.recv_queue.len() as u32 - 2);
        nic.recv_queue.last_mut().unwrap().status = 3;
        nic.recv_queue[0].status = 3;
        unsafe {
            *(nic.recv_buffers[0] as *mut u8) = 7;
        }
        assert_eq!(nic.receive().unwrap()[0], 7);
        assert_eq!(nic.registers[E1000_RDT].read(), 0);
        assert!(nic.send(&[1; 64]));
        assert_eq!(nic.send_queue[0].len, 64);
        nic.send_queue[1].status = 0;
        assert!(!nic.send(&[1; 64]));
        assert_eq!((nic.stats.rx_packets, nic.stats.rx_bytes), (3, 192));
        assert_eq!((nic.stats.rx_errors, nic.stats.rx_dropped), (1, 5));
        assert_eq!((nic.stats.tx_packets, nic.stats.tx_bytes), (1, 64));
        assert_eq!(nic.stats.tx_dropped, 1);
    }
}

mod arch {
    pub mod cpu {
        pub fn cpu_id() -> usize {
            0
        }
        pub static CPU_NUM: spin::Once<usize> = spin::Once::new();
    }
    pub mod io {
        #[derive(Debug)]
        pub struct IoVec;
    }
    pub mod interrupt {
        use std::cell::Cell;
        thread_local! {pub static IRQ:Cell<usize>=const { Cell::new(1) };}
        pub unsafe fn disable_and_store() -> usize {
            IRQ.with(|i| i.replace(0))
        }
        pub unsafe fn restore(flags: usize) {
            IRQ.with(|i| i.set(flags))
        }
        pub mod ipi {
            pub enum IpiType {
                Sched,
            }
            pub fn send_ipi(_: impl Fn(), _: Option<u8>, _: bool, _: IpiType) {}
        }
        pub mod timer {
            pub fn tick_microsecond() -> std::time::Duration {
                std::time::Duration::ZERO
            }
        }
    }
}

mod random {
    pub fn next_u64() -> u64 {
        12345
    }
}

mod drivers {
    use smoltcp::{
        iface::SocketHandle,
        wire::{IpEndpoint, IpListenEndpoint},
    };
    pub mod isomorphic_drivers {
        pub use crate::provider;
        pub mod net {
            pub mod ethernet {
                pub use crate::structs;
            }
        }
    }
    pub struct Driver(pub std::sync::Mutex<smoltcp::iface::Interface>);
    pub static NETWORK_DRIVERS: spin::RwLock<Vec<std::sync::Arc<Driver>>> =
        spin::RwLock::new(Vec::new());
    impl Driver {
        pub fn ipv4_addr(&self) -> Option<smoltcp::wire::Ipv4Address> {
            self.0.lock().unwrap().ipv4_addr()
        }
        pub fn ip_addrs(&self) -> Vec<smoltcp::wire::IpCidr> {
            self.0.lock().unwrap().ip_addrs().to_vec()
        }
        pub fn poll(&self) {}
        pub fn connect(
            &self,
            remote: IpEndpoint,
            local: IpListenEndpoint,
            handle: SocketHandle,
        ) -> crate::error::KResult<()> {
            let mut iface = self.0.lock().unwrap();
            crate::net::SOCKET_SET
                .lock()
                .get_mut::<smoltcp::socket::tcp::Socket>(handle)
                .connect(iface.context(), remote, local)
                .map_err(|_| crate::error::Errno::EINVAL)
        }
    }
}

#[test]
fn exclusion_and_nested_irq_restore() {
    use arch::interrupt::IRQ;
    let a = mutex::SpinLockNoInterrupt::new(());
    let b = mutex::SpinLockNoInterrupt::new(());
    let outer = a.lock();
    drop(b.lock());
    assert_eq!(IRQ.get(), 0);
    drop(outer);
    assert_eq!(IRQ.get(), 1);
    let lock = mutex::SpinLock::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..20000 {
                    *lock.lock() += 1;
                }
            });
        }
    });
    assert_eq!(*lock.lock(), 80000);
}

#[test]
fn scheduler_skips_sleepers_and_preserves_wake_during_poll() {
    use std::{
        future::poll_fn,
        sync::{
            atomic::{AtomicUsize, Ordering::SeqCst},
            Arc,
        },
        task::Poll,
    };
    arch::cpu::CPU_NUM.call_once(|| 1);
    let sched = scheduler::Scheduler::new(Box::new(scheduler::Fifo::new()));
    sched.init();
    let polls = Arc::new(AtomicUsize::new(0));
    let count = polls.clone();
    sched.spawn(
        poll_fn(move |cx| {
            if count.fetch_add(1, SeqCst) == 0 {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }),
        None,
    );
    let other = Arc::new(AtomicUsize::new(0));
    let count = other.clone();
    sched.spawn(
        async move {
            for _ in 0..8 {
                count.fetch_add(1, SeqCst);
                scheduler::wait_for_interrupt().await;
            }
        },
        None,
    );
    for _ in 0..16 {
        scheduler::notify_waiters();
        sched.start_schedule();
    }
    assert_eq!(polls.load(SeqCst), 2);
    assert_eq!(other.load(SeqCst), 8);
}

#[test]
fn poll_layout_and_masks() {
    use rcore_fs::vfs::PollStatus;
    assert_eq!(size_of::<sys::Pollfd>(), 8);
    assert_eq!(std::mem::offset_of!(sys::Pollfd, revents), 6);
    assert_eq!(size_of::<sys::EpollEvent>(), 12);
    let mask = |req, read, write| {
        sys::poll_mask(
            req,
            PollStatus {
                read,
                write,
                error: false,
            },
            false,
        )
    };
    assert_eq!(mask(1, true, false), 1);
    assert_eq!(mask(1, false, true), 0);
    assert_eq!(mask(5, true, true), 5);
    assert_eq!(
        sys::poll_mask(
            0,
            PollStatus {
                read: false,
                write: false,
                error: true
            },
            true
        ),
        24
    );
}

// Tests sharing SOCKET_SET must not poll or close each other's sockets.
static NETWORK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn loopback() -> (smoltcp::phy::Loopback, std::sync::Arc<drivers::Driver>) {
    use smoltcp::{
        iface::{Config, Interface},
        phy::{Loopback, Medium},
        wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr},
    };
    let mut dev = Loopback::new(Medium::Ethernet);
    let mut config = Config::new();
    config.hardware_addr = Some(HardwareAddress::Ethernet(EthernetAddress([
        2, 0, 0, 0, 0, 1,
    ])));
    let mut interface = Interface::new(config, &mut dev);
    let ip = IpAddress::v4(192, 168, 179, 233);
    interface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ip, 24)).unwrap());
    let driver = std::sync::Arc::new(drivers::Driver(std::sync::Mutex::new(interface)));
    drivers::NETWORK_DRIVERS.write().push(driver.clone());
    (dev, driver)
}

#[test]
fn cold_dns_and_gateway_do_not_serialize_arp_discovery() {
    use net::arp::companion_request;
    use smoltcp::{
        iface::SocketSet,
        phy::{Device, RxToken, TxToken},
        socket::udp::{PacketBuffer, PacketMetadata, Socket},
        time::Instant,
        wire::{ArpOperation, ArpPacket, EthernetAddress, EthernetFrame, Ipv4Address},
    };

    let _guard = NETWORK.lock().unwrap();
    let (mut dev, driver) = loopback();
    let mut iface = driver.0.lock().unwrap();
    let gateway = Ipv4Address::new(192, 168, 179, 1);
    let dns = Ipv4Address::new(192, 168, 179, 3);
    let resolver = Some("192.168.179.3");
    iface.routes_mut().add_default_ipv4_route(gateway).unwrap();
    let buffer = || PacketBuffer::new(vec![PacketMetadata::EMPTY], vec![0; 64]);
    let mut udp = Socket::new(buffer(), buffer());
    udp.bind(10000).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(udp);

    // Cold boot, then repeat after the 60 s neighbor lifetime.
    for start in [0, 65_000] {
        let now = Instant::from_millis(start);
        let udp = sockets.get_mut::<Socket>(handle);
        udp.send_slice(b"query", (dns, 53).into()).unwrap();
        iface.poll(now, &mut dev, &mut sockets);
        let mut request = dev.receive(now).unwrap().0.consume(|bytes| bytes.to_vec());
        let mut probe = request.clone();
        assert!(companion_request(&mut probe, gateway, None).is_none());
        assert!(companion_request(&mut probe, gateway, Some("")).is_none());
        assert_eq!(probe, request);
        companion_request(&mut probe, gateway, resolver).unwrap();

        // The reverse order should prefetch DNS from the gateway probe.
        let mut reverse = probe.clone();
        assert_eq!(
            companion_request(&mut reverse, gateway, resolver).unwrap(),
            request
        );
        let mut unrelated = request.clone();
        let mut frame = EthernetFrame::new_checked(unrelated.as_mut_slice()).unwrap();
        ArpPacket::new_checked(frame.payload_mut())
            .unwrap()
            .set_target_protocol_addr(&[192, 168, 179, 42]);
        assert!(companion_request(&mut unrelated, gateway, resolver).is_none());

        // Simulate both Ethernet replies with distinct MACs.
        for (bytes, peer) in [(&mut request, dns), (&mut probe, gateway)] {
            let mut frame = EthernetFrame::new_checked(bytes.as_mut_slice()).unwrap();
            let local = frame.src_addr();
            let remote = EthernetAddress([2, 1, 2, 3, 4, peer.0[3]]);
            frame.set_dst_addr(local);
            frame.set_src_addr(remote);
            let mut arp = ArpPacket::new_checked(frame.payload_mut()).unwrap();
            assert_eq!(arp.operation(), ArpOperation::Request);
            assert_eq!(arp.target_protocol_addr(), peer.as_bytes());
            arp.set_operation(ArpOperation::Reply);
            arp.set_target_hardware_addr(local.as_bytes());
            arp.set_source_hardware_addr(remote.as_bytes());
            arp.set_target_protocol_addr(&[192, 168, 179, 233]);
            arp.set_source_protocol_addr(peer.as_bytes());
            assert!(companion_request(bytes, gateway, resolver).is_none());
            dev.transmit(now)
                .unwrap()
                .consume(bytes.len(), |buf| buf.copy_from_slice(bytes));
        }
        iface.poll(Instant::from_millis(start + 2), &mut dev, &mut sockets);
        // A one-packet TX queue must drain immediately for off-link traffic
        // even though the interface's one-second ARP timer is still active.
        let udp = sockets.get_mut::<Socket>(handle);
        udp.send_slice(b"first", (Ipv4Address::new(192, 0, 2, 1), 1234).into())
            .unwrap();
        iface.poll(Instant::from_millis(start + 5), &mut dev, &mut sockets);
        assert!(sockets.get::<Socket>(handle).can_send());
    }
    drivers::NETWORK_DRIVERS.write().clear();
}

#[test]
fn tcp_backlog_skips_closed_slots_and_preserves_accepted_streams() {
    use crate::net::{Shutdown, Socket, TcpStream, SOCKET_SET};
    use error::Errno;
    use smoltcp::{socket::tcp::Socket as Tcp, time::Instant};
    let _guard = NETWORK.lock().unwrap();
    let (mut dev, driver) = loopback();
    let mut server = TcpStream::new();
    server.bind(([0, 0, 0, 0], 8080).into()).unwrap();
    server.listen(2).unwrap();
    assert!(matches!(server.accept(), Err(Errno::EAGAIN)));
    let mut clients = Vec::new();
    for port in [40001u16, 40002] {
        let mut client = TcpStream::new();
        client.bind(([0, 0, 0, 0], port).into()).unwrap();
        assert_eq!(
            client.connect(([192, 168, 179, 233], 8080).into()),
            Err(Errno::EINPROGRESS)
        );
        assert_eq!(client.finish_connect(), Err(Errno::EAGAIN));
        clients.push(client);
    }
    let mut advance = |from| {
        let mut interface = driver.0.lock().unwrap();
        let mut set = SOCKET_SET.lock();
        for n in from..from + 16 {
            interface.poll(Instant::from_millis(n), &mut dev, &mut set);
        }
    };
    advance(0);
    for client in &clients {
        client.finish_connect().unwrap();
    }
    {
        let mut set = SOCKET_SET.lock();
        let first = set.iter().next().unwrap().0;
        set.get_mut::<Tcp>(first).abort();
    }
    assert!(server.poll().unwrap().read);
    let mut child = server.accept().unwrap();
    let port = child.peer_addr().unwrap().port();
    assert_eq!(port, 40002);
    assert_eq!(child.addr().unwrap().port(), 8080);
    assert!(!server.poll().unwrap().read);
    let copy = server.clone();
    drop(server);
    let mut other = TcpStream::new();
    assert_eq!(
        other.bind(([0, 0, 0, 0], 8080).into()),
        Err(Errno::EADDRINUSE)
    );
    drop(copy);
    other.bind(([0, 0, 0, 0], 8080).into()).unwrap();
    assert_eq!(child.read(&mut []).unwrap().0, 0);
    assert_eq!(child.read(&mut [0]), Err(Errno::EAGAIN));
    assert_eq!(child.write(b"test", None), Ok(4));
    child.shutdown(Shutdown::Write).unwrap();
    assert_eq!(child.write(b"x", None), Err(Errno::EPIPE));
    advance(20);
    let mut data = [0; 4];
    assert_eq!(clients[1].read(&mut data).unwrap().0, 4);
    assert_eq!(&data, b"test");
    assert_eq!(clients[1].read(&mut data).unwrap().0, 0);
    child.shutdown(Shutdown::Read).unwrap();
    assert_eq!(child.read(&mut [0]).unwrap().0, 0);
    drivers::NETWORK_DRIVERS.write().clear();
}

#[test]
fn udp_autobind_poll_and_connected_peer_filter() {
    use crate::net::{Socket, UdpStream, SOCKET_SET};
    use error::Errno;
    use smoltcp::time::Instant;
    let _guard = NETWORK.lock().unwrap();
    let mut client = UdpStream::new();
    let server_addr = ([192, 168, 179, 233], 53).into();
    assert_eq!(
        client.write(b"query", Some(server_addr)),
        Err(Errno::ENETUNREACH)
    );
    let (mut dev, driver) = loopback();
    let mut advance = |start| {
        let mut interface = driver.0.lock().unwrap();
        let mut set = SOCKET_SET.lock();
        for n in start..start + 8 {
            interface.poll(Instant::from_millis(n), &mut dev, &mut set);
        }
    };
    let mut server = UdpStream::new();
    server.bind(([0, 0, 0, 0], 53).into()).unwrap();
    let mut other = UdpStream::new();
    assert_eq!(other.bind(server_addr), Err(Errno::EADDRINUSE));
    let mut buf = [0; 8];
    client.set_nonblocking(true).unwrap();
    client.set_cloexec(true);
    let mut copy = client.clone();
    assert!(copy.nonblocking());
    copy.set_cloexec(false);
    assert!(client.cloexec());
    assert_eq!(copy.read(&mut buf), Err(Errno::EAGAIN));
    assert!(!client.poll().unwrap().read);
    assert_eq!(copy.write(b"query", Some(server_addr)), Ok(5));
    let port = client.addr().unwrap().port();
    assert!(port >= 49152);
    advance(0);
    assert!(server.poll().unwrap().read);
    let (n, client_addr) = server.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"query");
    assert_eq!(client_addr.unwrap().port(), port);
    assert_eq!(server.read(&mut buf), Err(Errno::EAGAIN));
    client.connect(server_addr).unwrap();
    assert_eq!(other.write(b"noise", client_addr), Ok(5));
    advance(10);
    assert!(!copy.poll().unwrap().read);
    assert_eq!(server.write(b"response", client_addr), Ok(8));
    advance(20);
    assert!(client.poll().unwrap().read);
    assert_eq!(copy.read(&mut buf), Ok((8, Some(server_addr))));
    assert_eq!(&buf, b"response");
    assert_eq!(copy.write(&[], None), Ok(0));
    advance(30);
    assert_eq!(server.read(&mut buf), Ok((0, client_addr)));
    assert_eq!(copy.write(&[0; 1473], None), Err(Errno::EMSGSIZE));
    drop(server);
    UdpStream::new().bind(server_addr).unwrap();
    drivers::NETWORK_DRIVERS.write().clear();
}

#[test]
fn echo_limits_transmit_and_isolates_sockets_with_the_same_user_id() {
    use crate::net::{RawSocket, Socket, SOCKET_SET};
    use error::Errno;
    use smoltcp::{
        time::Instant,
        wire::{Icmpv4Packet, Ipv4Packet},
    };
    let _guard = NETWORK.lock().unwrap();
    let (mut dev, driver) = loopback();
    let local = ([192, 168, 179, 233], 0).into();
    let mut first = RawSocket::echo(true).unwrap();
    let second = RawSocket::echo(true).unwrap();
    let dgram = RawSocket::echo(false).unwrap();
    let request = [8, 0, 0, 0, 0x12, 0x34, 0, 1, 0x55];
    assert_eq!(
        first.bind(([192, 168, 179, 1], 0).into()),
        Err(Errno::EADDRNOTAVAIL)
    );
    assert_eq!(
        first.setsockopt(sys::SocketOptions::IpHdrincl, vec![1, 0, 0, 0]),
        Err(Errno::EPERM)
    );
    assert_eq!(first.write(&[0; 8], Some(local)), Err(Errno::EPERM));
    assert_eq!(
        first.write(&[8, 1, 0, 0, 0, 0, 0, 1], Some(local)),
        Err(Errno::EPERM)
    );
    assert_eq!(first.write(&request[..4], Some(local)), Err(Errno::EINVAL));
    assert_eq!(
        first.write(&request, Some(([192, 168, 179, 255], 0).into())),
        Err(Errno::EACCES)
    );
    assert_eq!(first.write(&request, Some(local)), Ok(request.len()));
    assert_eq!(dgram.write(&request, Some(local)), Ok(request.len()));
    {
        let mut iface = driver.0.lock().unwrap();
        let mut sockets = SOCKET_SET.lock();
        for n in 0..12 {
            iface.poll(Instant::from_millis(n), &mut dev, &mut sockets);
        }
    }
    let mut buf = [0u8; 128];
    assert!(!second.poll().unwrap().read);
    assert_eq!(second.read(&mut buf), Err(Errno::EAGAIN));
    assert!(first.poll().unwrap().read);
    let (n, from) = first.clone().read(&mut buf).unwrap();
    assert_eq!(from, Some(local));
    let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
    // smoltcp answers locally with a TTL of 64. Preserve the incoming
    // IPv4 header when restoring the application's ICMP identifier.
    assert_eq!(ip.hop_limit(), 64);
    assert!(ip.verify_checksum());
    let reply = Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert!(reply.verify_checksum());
    assert_eq!(reply.echo_ident(), 0x1234);
    assert_eq!(reply.data(), &[0x55]);
    assert!(!first.poll().unwrap().read);
    let (n, _) = dgram.read(&mut buf).unwrap();
    assert_eq!(n, request.len());
    let reply = Icmpv4Packet::new_checked(&buf[..n]).unwrap();
    assert_eq!(reply.echo_ident(), dgram.addr().unwrap().port());
    assert!(reply.verify_checksum());
    drivers::NETWORK_DRIVERS.write().clear();
}
