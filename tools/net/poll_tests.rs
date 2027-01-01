//! Event registrations behind poll, select, epoll and blocking sockets.
//! No timer tick runs here, so a missing wakeup cannot go unnoticed.
use crate::{
    arch::interrupt::timer::monotonic,
    error::Errno,
    fs::{epoll::EdgeSource, eventfd::EventFd},
    net::{
        retry, retry_on,
        unix::{Key, UnixSocket, CAPACITY},
        Shutdown, Socket, TcpStream, UdpStream,
    },
    pipe::{self, PipeEnd},
    process::poller::{armed, expire, wait},
    sys::{PollEvents, SocketOptions},
};
use std::{
    future::Future,
    pin::{pin, Pin},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};

const IN: u16 = PollEvents::IN.bits();
const OUT: u16 = PollEvents::OUT.bits();
const HUP: u16 = PollEvents::HUP.bits();

#[derive(Default)]
struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}

/// A suspended system call and the number of times it was woken.
struct Call<'a, T> {
    future: Pin<Box<dyn Future<Output = T> + 'a>>,
    wakes: Arc<Counter>,
}

impl<'a, T: PartialEq + std::fmt::Debug> Call<'a, T> {
    /// Start a call that has to wait.
    fn sleep(future: impl Future<Output = T> + 'a) -> Self {
        let mut call = Self {
            future: Box::pin(future),
            wakes: Default::default(),
        };
        assert!(call.step().is_pending());
        assert!(!call.woken());
        call
    }

    fn step(&mut self) -> Poll<T> {
        let waker = Waker::from(self.wakes.clone());
        self.future.as_mut().poll(&mut Context::from_waker(&waker))
    }

    fn woken(&self) -> bool {
        self.wakes.0.swap(0, SeqCst) != 0
    }

    fn finish(mut self, expected: T) {
        assert!(self.woken(), "no wakeup");
        assert_eq!(self.step(), Poll::Ready(expected));
    }
}

/// poll() on one object, without a timeout.
fn poll(object: &dyn EdgeSource, events: u16) -> impl Future<Output = Option<u16>> + '_ {
    wait(None, move |poller| {
        if let Some(poller) = poller {
            object.subscribe(events, poller);
        }
        Some(object.edge(events).0).filter(|&ready| ready != 0)
    })
}

fn poll_socket(socket: &dyn Socket, events: u16) -> impl Future<Output = Option<u16>> + '_ {
    wait(None, move |poller| {
        if let Some(poller) = poller {
            socket.subscribe(events, poller);
        }
        let status = socket.poll().unwrap();
        Some(crate::sys::poll_mask(events, status, socket.hangup())).filter(|&ready| ready != 0)
    })
}

fn now<T>(f: impl Future<Output = T>) -> T {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("unexpected blocking I/O"),
    }
}

#[test]
fn pipe_changes_wake_only_the_interested_side() {
    let (reader, writer) = PipeEnd::pair(1, Default::default());
    let input = Call::sleep(poll(&*reader, IN));
    let hangup = Call::sleep(poll(&*reader, 0));
    // The fast path cannot wake pollers and must not swallow the event.
    assert!(writer.try_ready(true, &mut [1]).is_none());
    assert!(!input.woken());
    assert_eq!(now(writer.write(&[1], true)), Ok(1));
    assert!(!hangup.woken());
    input.finish(Some(IN));
    // The registration is used up. Later short transfers are fast again.
    assert!(writer.try_ready(true, &mut [2]).is_some());

    let fill = vec![0; pipe::CAPACITY];
    while now(writer.write(&fill, true)).is_ok() {}
    while now(writer.write(&[0], true)).is_ok() {}
    let output = Call::sleep(poll(&*writer, OUT));
    // Poll reports space for a whole atomic write, and not a byte less.
    assert!(reader.try_ready(false, &mut [0]).is_none());
    assert_eq!(now(reader.discard(4095, true)), Ok(4095));
    assert!(!output.woken());
    assert_eq!(now(reader.discard(1, true)), Ok(1));
    output.finish(Some(OUT));
    assert!(!hangup.woken());
    drop(writer);
    hangup.finish(Some(HUP));

    let (reader, writer) = PipeEnd::pair(2, Default::default());
    let broken = Call::sleep(poll(&*writer, 0));
    drop(reader);
    broken.finish(Some(PollEvents::ERR.bits()));
}

#[test]
fn eventfd_wakes_pollers_and_blocked_calls() {
    let event = EventFd::new(0, false);
    let max = (u64::MAX - 1).to_ne_bytes();
    let (mut a, mut b) = ([0; 8], [0; 8]);
    let input = Call::sleep(poll(&event, IN));
    let mut first = Call::sleep(event.read(&mut a, false));
    let second = Call::sleep(event.read(&mut b, false));
    assert!(event.try_ready(true, &mut 7u64.to_ne_bytes()).is_none());
    assert_eq!(now(event.write(&7u64.to_ne_bytes(), false)), Ok(8));
    input.finish(Some(IN));
    second.finish(Ok(8));
    assert_eq!(b, 7u64.to_ne_bytes());
    // Losing the race puts the other reader back to sleep.
    assert!(first.woken() && first.step().is_pending());
    assert_eq!(now(event.write(&max, false)), Ok(8));
    first.finish(Ok(8));
    assert_eq!(now(event.write(&max, false)), Ok(8));
    let output = Call::sleep(poll(&event, OUT));
    let one = 1u64.to_ne_bytes();
    let blocked = Call::sleep(event.write(&one, false));
    assert!(event.try_ready(false, &mut b).is_none());
    assert_eq!(now(event.read(&mut b, true)), Ok(8));
    output.finish(Some(OUT));
    blocked.finish(Ok(8));
    assert_eq!(now(event.read(&mut b, true)), Ok(8));
    assert_eq!(now(event.read(&mut b, true)), Err(Errno::EAGAIN));
}

#[test]
fn unix_stream_wakes_for_data_space_shutdown_and_close() {
    let [a, b] = UnixSocket::pair(1, false, false, 100).unwrap();
    let input = Call::sleep(poll_socket(&b, IN));
    let mut byte = [0];
    let blocked = Call::sleep(retry(&b, 0, false, || b.read(&mut byte)));
    assert_eq!(a.write(b"x", None), Ok(1));
    input.finish(Some(IN));
    blocked.finish(Ok((1, None)));
    assert_eq!(byte, *b"x");

    assert_eq!(a.write(&vec![0; CAPACITY], None), Ok(CAPACITY));
    let output = Call::sleep(poll_socket(&a, OUT));
    let blocked = Call::sleep(retry(&a, 0, true, || a.write(b"y", None)));
    b.receive(&mut [0], 2).unwrap(); // MSG_PEEK frees no space.
    assert!(!output.woken() && !blocked.woken());
    b.read(&mut [0]).unwrap();
    output.finish(Some(OUT));
    blocked.finish(Ok(1));

    b.read(&mut vec![0; CAPACITY]).unwrap();
    let input = Call::sleep(poll_socket(&b, IN));
    a.clone().shutdown(Shutdown::Write).unwrap();
    input.finish(Some(IN));
    let hangup = Call::sleep(poll_socket(&a, 0));
    drop(b);
    hangup.finish(Some(HUP));
}

#[test]
fn unix_listener_and_named_datagrams_wake_both_sides() {
    let bind = |kind, name: &[u8]| {
        let socket = UnixSocket::new(kind, 1);
        let key = Key::Abstract(1, kind, name.to_vec());
        socket
            .bind_name(name.to_vec(), || Ok((key.clone(), None)))
            .unwrap();
        let target = socket.lookup(&key).unwrap();
        (socket, target)
    };
    let (mut server, target) = bind(1, b"poll-stream");
    server.listen(1).unwrap();
    let accept = Call::sleep(poll_socket(&server, IN));
    let first = UnixSocket::new(1, 1);
    let unconnected = Call::sleep(poll_socket(&first, IN));
    first.connect_to(&target).unwrap();
    accept.finish(Some(IN));
    // Space now depends on the peer. Epoll may be waiting for an edge.
    assert!(unconnected.woken());
    // The backlog is full. The next client waits for accept().
    let second = UnixSocket::new(1, 1);
    let connect = || second.connect_to(&target);
    let blocked = Call::sleep(retry_on(
        &second,
        0,
        true,
        |poller| target.subscribe(poller),
        connect,
    ));
    let child = server.accept().unwrap();
    blocked.finish(Ok(()));
    let input = Call::sleep(poll_socket(&first, IN));
    child.write(b"hi", None).unwrap();
    input.finish(Some(IN));
    let blocked = Call::sleep(retry(&second, 0, false, || second.read(&mut [0])));
    drop(server);
    blocked.finish(Ok((0, None)));

    let (inbox, target) = bind(2, b"poll-dgram");
    let sender = UnixSocket::new(2, 1);
    sender.send_to(&vec![0; CAPACITY], Some(&target)).unwrap();
    let blocked = Call::sleep(retry_on(
        &sender,
        0,
        true,
        |poller| target.subscribe(poller),
        || sender.send_to(b"z", Some(&target)),
    ));
    inbox.read(&mut [0]).unwrap();
    blocked.finish(Ok(1));
    sender
        .send_to(&vec![0; CAPACITY - 1], Some(&target))
        .unwrap();
    let blocked = Call::sleep(retry_on(
        &sender,
        0,
        true,
        |poller| target.subscribe(poller),
        || sender.send_to(b"z", Some(&target)),
    ));
    drop(inbox);
    blocked.finish(Err(Errno::ECONNREFUSED));

    let idle = UnixSocket::new(2, 1);
    let waiting = Call::sleep(poll_socket(&idle, IN));
    let (_inbox, target) = bind(2, b"poll-peer");
    idle.connect_to(&target).unwrap();
    assert!(waiting.woken());
}

#[test]
fn timeouts_expire_in_order_and_leave_with_their_call() {
    // Keep this test's timers in a shard of their own.
    const CPU: usize = 37;
    crate::arch::cpu::CPU.set(CPU);
    let sleep = |ms| {
        let end = monotonic() + Duration::from_millis(ms);
        (end, Call::sleep(wait(Some(end), |_| None::<()>)))
    };
    let (_, later) = sleep(3_600_000);
    let (_, cancelled) = sleep(10);
    let (end, mut short) = sleep(20);
    let wakes = cancelled.wakes.clone();
    assert_eq!(armed(CPU), 3);
    drop(cancelled);
    assert_eq!(armed(CPU), 2);
    expire(end - Duration::from_millis(1));
    assert!(!short.woken() && !later.woken());
    // A late event finds the call gone. An early wakeup sleeps again.
    assert!(short.step().is_pending());
    while monotonic() < end {
        std::thread::yield_now();
    }
    expire(monotonic());
    assert_eq!(wakes.0.load(SeqCst), 0);
    short.finish(None);
    assert!(!later.woken());
    drop(later);
    assert_eq!(armed(CPU), 0);

    let [mut a, _b] = UnixSocket::pair(1, false, false, 200).unwrap();
    let mut value = 0u64.to_ne_bytes().to_vec();
    value.extend(5_000u64.to_ne_bytes());
    a.setsockopt(SocketOptions::SoRcvTimeo, value).unwrap();
    let blocked = Call::sleep(retry(&a, 0, false, || a.read(&mut [0])));
    std::thread::sleep(Duration::from_millis(6));
    expire(monotonic());
    blocked.finish(Err(Errno::EAGAIN));
}

#[test]
fn abandoned_registrations_do_not_accumulate() {
    use crate::process::poller::Pollers;
    let mut idle = Pollers::new();
    let mut total = 0;
    for _ in 0..1000 {
        let mut call = pin!(wait(None, |poller| {
            idle.add(poller?, IN);
            None::<()>
        }));
        let _ = call.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        total += 1;
    }
    assert_eq!(total, 1000);
    assert!(!idle.waiting(PollEvents::IN));
    assert!(idle.len() <= 8);
}

/// Park the host thread like the scheduler suspends a task.
struct Parker(std::thread::Thread, AtomicBool);
impl Wake for Parker {
    fn wake(self: Arc<Self>) {
        self.1.store(true, SeqCst);
        self.0.unpark();
    }
}

fn block_on<T>(f: impl Future<Output = T>) -> T {
    let parker = Arc::new(Parker(std::thread::current(), AtomicBool::new(false)));
    let waker = Waker::from(parker.clone());
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(value) = f.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        let start = Instant::now();
        while !parker.1.swap(false, SeqCst) {
            assert!(start.elapsed().as_secs() < 20, "lost wakeup");
            std::thread::park_timeout(Duration::from_secs(1));
        }
    }
}

#[test]
fn racing_pollers_never_miss_a_transfer() {
    const ROUNDS: u32 = 20_000;
    let (requests, ask) = PipeEnd::pair(10, Default::default());
    let (replies, answer) = PipeEnd::pair(11, Default::default());
    let [a, b] = UnixSocket::pair(1, false, false, 300).unwrap();
    let event = EventFd::new(0, true);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0..ROUNDS {
                assert_eq!(block_on(poll(&*requests, IN)), Some(IN));
                let mut word = [0; 4];
                assert_eq!(now(requests.read(&mut word, true)), Ok(4));
                assert_eq!(u32::from_ne_bytes(word), i);
                assert_eq!(now(answer.write(&word, true)), Ok(4));
                if i % 2 == 0 {
                    assert_eq!(block_on(poll_socket(&b, IN)), Some(IN));
                }
                let n = block_on(retry(&b, 0, false, || b.read(&mut word)));
                assert_eq!(n, Ok((4, None)));
                assert_eq!(now(event.write(&1u64.to_ne_bytes(), true)), Ok(8));
            }
        });
        for i in 0..ROUNDS {
            assert_eq!(now(ask.write(&i.to_ne_bytes(), true)), Ok(4));
            assert_eq!(block_on(poll(&*replies, IN)), Some(IN));
            let mut word = [0; 4];
            assert_eq!(now(replies.read(&mut word, true)), Ok(4));
            assert_eq!(a.write(&word, None), Ok(4));
            assert_eq!(block_on(event.read(&mut [0; 8], false)), Ok(8));
        }
    });
}

#[test]
fn network_sockets_wake_for_connections_data_and_shutdown() {
    use crate::{drivers::NETWORK_DRIVERS, net::SOCKET_SET};
    let _guard = crate::NETWORK.lock().unwrap();
    let (mut dev, driver) = crate::loopback();
    let mut time = 0;
    let mut deliver = || {
        let mut iface = driver.0.lock().unwrap();
        let mut sets = SOCKET_SET.lock();
        let set = sets.stack(crate::net::Network::Ethernet);
        for _ in 0..64 {
            iface.poll(smoltcp::time::Instant::from_millis(time), &mut dev, set);
            time += 1;
        }
    };
    let address = ([192, 168, 179, 233], 8123).into();
    let mut server = TcpStream::new(Default::default());
    server.bind(([0, 0, 0, 0], 8123).into()).unwrap();
    server.listen(1).unwrap();
    for _ in 0..3 {
        let accept = Call::sleep(poll_socket(&server, IN));
        let accepting = Call::sleep(retry(&server, 0, false, || server.accept().map(|_| ())));
        let mut client = TcpStream::new(Default::default());
        assert_eq!(client.connect(address), Err(Errno::EINPROGRESS));
        let connected = Call::sleep(poll_socket(&client, OUT));
        deliver();
        connected.finish(Some(OUT));
        accept.finish(Some(IN));
        // This one takes the only slot of the backlog and replaces it.
        drop(accepting);
        let mut child = server.accept().unwrap();

        let input = Call::sleep(poll_socket(&*child, IN));
        let mut byte = [0];
        let blocked = Call::sleep(retry(&*child, 0, false, || child.read(&mut byte)));
        client.write(b"x", None).unwrap();
        deliver();
        input.finish(Some(IN));
        blocked.finish(Ok((1, Some(client.addr().unwrap()))));
        assert_eq!(byte, *b"x");

        // Stop reading until the window and the send buffer are full.
        let mut sent = 0;
        while let Ok(n) = client.write(&[7; 4096], None) {
            sent += n;
            deliver();
        }
        let output = Call::sleep(poll_socket(&client, OUT));
        while sent > 0 {
            sent -= child.read(&mut [0; 65536]).unwrap().0;
            deliver();
        }
        output.finish(Some(OUT));

        let input = Call::sleep(poll_socket(&*child, IN));
        client.shutdown(Shutdown::Write).unwrap();
        deliver();
        input.finish(Some(IN));
        let end = Call::sleep(retry(&client, 0, false, || client.read(&mut [0])));
        child.shutdown(Shutdown::Write).unwrap();
        deliver();
        end.finish(Ok((0, Some(address))));
    }

    // Two waiting calls share a backlog of one. Accepting the first
    // connection must leave the second call registered with its successor.
    let waiting = Call::sleep(poll_socket(&server, IN));
    let mut first = TcpStream::new(Default::default());
    assert_eq!(first.connect(address), Err(Errno::EINPROGRESS));
    deliver();
    assert!(waiting.woken());
    let mut accepted = None;
    let late = Call::sleep(wait(None, |poller| {
        // Another call accepts right after this one has registered.
        server.subscribe(IN, poller?);
        if accepted.is_none() {
            accepted = server.accept().ok();
        }
        server.poll().unwrap().read.then_some(())
    }));
    let mut second = TcpStream::new(Default::default());
    assert_eq!(second.connect(address), Err(Errno::EINPROGRESS));
    deliver();
    late.finish(Some(()));
    drop((waiting, first, second));

    let mut inbox = UdpStream::new(Default::default());
    inbox.bind(([0, 0, 0, 0], 8124).into()).unwrap();
    let input = Call::sleep(poll_socket(&inbox, IN));
    let blocked = Call::sleep(retry(&inbox, 0, false, || {
        inbox.read(&mut [0; 8]).map(|(n, _)| n)
    }));
    let sender = UdpStream::new(Default::default());
    let to = Some(([192, 168, 179, 233], 8124).into());
    sender.write(b"query", to).unwrap();
    deliver();
    input.finish(Some(IN));
    blocked.finish(Ok(5));
    NETWORK_DRIVERS.replace(Vec::new());
}

/// An edge-triggered watch, like those of epoll.
struct Watch {
    source: Arc<dyn EdgeSource>,
    mask: u16,
    last: Option<(u16, u64)>,
}

impl Watch {
    fn new(socket: &dyn Socket, mask: u16) -> Self {
        Self {
            source: socket.edge_source().unwrap().upgrade().unwrap(),
            mask,
            last: None,
        }
    }

    fn event(&mut self) -> u16 {
        let (ready, sequence) = self.source.edge(self.mask);
        let seen = |(bits, seq)| seq == sequence && ready & !bits == 0;
        if ready == 0 || self.last.is_some_and(seen) {
            return 0;
        }
        self.last = Some((ready, sequence));
        ready
    }
}

#[test]
fn network_sockets_count_edges_between_samples() {
    use crate::{drivers::NETWORK_DRIVERS, net::SOCKET_SET};
    let _guard = crate::NETWORK.lock().unwrap();
    let (mut dev, driver) = crate::loopback();
    let mut time = 0;
    let mut deliver = || {
        let mut iface = driver.0.lock().unwrap();
        let mut sets = SOCKET_SET.lock();
        let set = sets.stack(crate::net::Network::Ethernet);
        for _ in 0..64 {
            iface.poll(smoltcp::time::Instant::from_millis(time), &mut dev, set);
            time += 1;
        }
    };
    let address = ([192, 168, 179, 233], 8125).into();
    let mut server = TcpStream::new(Default::default());
    server.bind(([0, 0, 0, 0], 8125).into()).unwrap();
    server.listen(2).unwrap();
    let mut incoming = Watch::new(&server, IN);
    assert_eq!(incoming.event(), 0);

    // Watch a socket before it connects, then again once it has.
    let mut client = TcpStream::new(Default::default());
    let mut connected = Watch::new(&client, OUT);
    assert_eq!(connected.event(), OUT | HUP);
    assert_eq!(client.connect(address), Err(Errno::EINPROGRESS));
    assert_eq!(connected.event(), 0);
    deliver();
    assert_eq!((connected.event(), connected.event()), (OUT, 0));
    assert_eq!((incoming.event(), incoming.event()), (IN, 0));
    // Another connection is an event even if the first is still queued,
    // and even on a listener that replaced an accepted one.
    let mut children = Vec::new();
    for _ in 0..3 {
        let mut other = TcpStream::new(Default::default());
        assert_eq!(other.connect(address), Err(Errno::EINPROGRESS));
        deliver();
        assert_eq!((incoming.event(), incoming.event()), (IN, 0));
        children.push((other, server.accept().unwrap()));
        assert_eq!(incoming.event(), 0);
    }
    let child = server
        .accept()
        .into_iter()
        .chain(children.drain(..).map(|(_, child)| child))
        .find(|child| child.peer_addr() == client.addr())
        .unwrap();

    // Each arrival counts. A read does not, whether it drains the socket
    // or not, and the next arrival can precede the next sample.
    let mut input = Watch::new(&*child, IN | OUT);
    assert_eq!(input.event(), OUT);
    let mut buf = [0; 8];
    for _ in 0..2 {
        for len in [1, 2] {
            client.write(b"xy", None).unwrap();
            deliver();
            assert_eq!((input.event(), input.event()), (IN | OUT, 0));
            assert_eq!(child.read(&mut buf[..len]).unwrap().0, len);
            assert_eq!(input.event(), 0);
        }
        assert_eq!(child.read(&mut buf).unwrap().0, 1);
        client.write(b"z", None).unwrap();
        deliver();
        assert_eq!((input.event(), input.event()), (IN | OUT, 0));
        assert_eq!(child.read(&mut buf).unwrap().0, 1);
        assert_eq!(child.read(&mut buf), Err(Errno::EAGAIN));
        assert_eq!(input.event(), 0);
    }

    // An acknowledgement alone is no event. Space after a full buffer is,
    // even if nobody looked while the buffer was full.
    let mut output = Watch::new(&client, OUT);
    assert_eq!(output.event(), OUT);
    client.write(b"x", None).unwrap();
    deliver();
    assert_eq!(output.event(), 0);
    for look in [false, true] {
        let mut sent = child.read(&mut buf).map_or(0, |_| 0);
        while let Ok(n) = client.write(&[7; 4096], None) {
            sent += n;
            deliver();
        }
        if look {
            assert_eq!(output.event(), 0);
        }
        while sent > 0 {
            sent -= child.read(&mut [0; 65536]).unwrap().0;
            deliver();
        }
        assert_eq!((output.event(), output.event()), (OUT, 0));
    }

    client.shutdown(Shutdown::Write).unwrap();
    deliver();
    let end = input.event();
    assert_eq!((end & IN, input.event()), (IN, 0));

    let mut inbox = UdpStream::new(Default::default());
    inbox.bind(([0, 0, 0, 0], 8126).into()).unwrap();
    let mut input = Watch::new(&inbox, IN);
    assert_eq!(input.event(), 0);
    let sender = UdpStream::new(Default::default());
    let to = Some(([192, 168, 179, 233], 8126).into());
    for _ in 0..2 {
        sender.write(b"a", to).unwrap();
        deliver();
        assert_eq!((input.event(), input.event()), (IN, 0));
        // Drain and refill before the next sample.
        assert_eq!(inbox.read(&mut buf).unwrap().0, 1);
        assert_eq!(inbox.read(&mut buf), Err(Errno::EAGAIN));
        sender.write(b"b", to).unwrap();
        deliver();
        assert_eq!((input.event(), input.event()), (IN, 0));
        assert_eq!(inbox.read(&mut buf).unwrap().0, 1);
        assert_eq!(input.event(), 0);
    }
    // The payload buffer fills up before the list of packets.
    let mut output = Watch::new(&sender, OUT);
    assert_eq!(output.event(), OUT);
    for _ in 0..2 {
        while sender.write(&[7; 1000], to).is_ok() {}
        assert_eq!(output.event(), 0);
        deliver();
        assert_eq!((output.event(), output.event()), (OUT, 0));
    }
    NETWORK_DRIVERS.replace(Vec::new());
}
