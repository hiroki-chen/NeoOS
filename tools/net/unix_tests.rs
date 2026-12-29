use crate::{
    error::Errno,
    net::{
        unix::{UnixSocket, CAPACITY},
        Shutdown, Socket,
    },
};

#[test]
fn stream_backpressure_and_last_close() {
    let [writer, reader] = UnixSocket::pair(1, true, false, 10);
    let duplicate = writer.clone();
    assert_eq!(writer.write(&vec![42; CAPACITY + 1], None), Ok(CAPACITY));
    assert_eq!(writer.write(b"x", None), Err(Errno::EAGAIN));
    assert!(!writer.poll().unwrap().write);
    assert_eq!(reader.read(&mut [0]), Ok((1, None)));
    assert!(writer.poll().unwrap().write);
    assert_eq!(writer.write(b"x", None), Ok(1));
    drop(writer);
    assert!(!reader.hangup());
    drop(duplicate);
    assert!(reader.hangup());
    let mut bytes = vec![0; CAPACITY];
    assert_eq!(reader.read(&mut bytes), Ok((CAPACITY, None)));
    assert!(bytes[..CAPACITY - 1].iter().all(|&byte| byte == 42));
    assert_eq!(bytes[CAPACITY - 1], b'x');
    assert_eq!(reader.read(&mut bytes), Ok((0, None)));
    assert_eq!(reader.write(&bytes, None), Err(Errno::EPIPE));
}

#[test]
fn shutdown_and_status_are_shared_but_cloexec_is_per_descriptor() {
    let [mut a, b] = UnixSocket::pair(1, false, false, 1);
    let mut copy = a.clone();
    copy.set_cloexec(true);
    copy.set_nonblocking(true).unwrap();
    assert!(a.nonblocking() && !a.cloexec() && !b.nonblocking());
    copy.shutdown(Shutdown::Write).unwrap();
    assert_eq!(a.write(b"x", None), Err(Errno::EPIPE));
    assert!(b.poll().unwrap().read && !b.hangup());
    assert_eq!(b.write(b"ok", None), Ok(2));
    assert_eq!(a.read(&mut [0; 2]), Ok((2, None)));
    a.shutdown(Shutdown::Read).unwrap();
    assert!(b.hangup());
}

#[test]
fn local_records_are_atomic_including_empty_datagrams() {
    for kind in [2, 5] {
        let [a, b] = UnixSocket::pair(kind, true, false, 20);
        assert_eq!(a.write(&vec![0; CAPACITY + 1], None), Err(Errno::EMSGSIZE));
        assert_eq!(a.write(&vec![0; CAPACITY - 1], None), Ok(CAPACITY - 1));
        assert_eq!(a.write(b"ab", None), Err(Errno::EAGAIN));
        assert_eq!(b.receive(&mut [0], 0x22), Ok(CAPACITY - 1)); // MSG_PEEK | MSG_TRUNC
        assert_eq!(b.receive(&mut [0], 0), Ok(1));
        assert!(!b.poll().unwrap().read);
        assert_eq!(a.write(&[], None), Ok(0));
        assert!(b.poll().unwrap().read);
        assert_eq!(b.read(&mut [0]), Ok((0, None)));
        assert_eq!(b.read(&mut [0]), Err(Errno::EAGAIN));
    }
}
