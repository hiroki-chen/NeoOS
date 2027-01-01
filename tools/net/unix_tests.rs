use crate::{
    error::Errno,
    net::{
        unix::{UnixSocket, CAPACITY},
        Shutdown, Socket,
    },
};

#[test]
fn stream_backpressure_and_last_close() {
    let [writer, reader] = UnixSocket::pair(1, true, false, 10).unwrap();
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
    let [mut a, b] = UnixSocket::pair(1, false, false, 1).unwrap();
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
        let [a, b] = UnixSocket::pair(kind, true, false, 20).unwrap();
        assert_eq!(a.write(&vec![0; CAPACITY + 1], None), Err(Errno::EMSGSIZE));
        assert_eq!(a.write(&vec![0; CAPACITY - 1], None), Ok(CAPACITY - 1));
        assert_eq!(a.write(b"ab", None), Err(Errno::EAGAIN));
        assert_eq!(b.receive(&mut [0], 0x22), Ok((CAPACITY - 1, None))); // MSG_PEEK | MSG_TRUNC
        assert_eq!(b.receive(&mut [0], 0), Ok((1, None)));
        assert!(!b.poll().unwrap().read);
        assert_eq!(a.write(&[], None), Ok(0));
        assert!(b.poll().unwrap().read);
        assert_eq!(b.read(&mut [0]), Ok((0, None)));
        assert_eq!(b.read(&mut [0]), Err(Errno::EAGAIN));
    }
}

#[test]
fn socketpair_keeps_peer_identity_and_rights_until_the_matching_read() {
    use crate::{fs::file::FileObject, net::unix::Rights};
    use std::sync::Arc;

    let [writer, reader] = UnixSocket::pair(1, false, false, 30).unwrap();
    assert_eq!(reader.peer_credentials(), [42, 1000, 1000]);
    let file = Arc::new(());
    let rights: Rights = Arc::from([FileObject(file.clone())]);
    assert_eq!(writer.write(b"a", None), Ok(1));
    assert_eq!(writer.send_msg(b"b", None, Some(&rights)), Ok(1));
    drop(rights);
    assert!(reader.receive_msg(&mut [0], 0).unwrap().2.is_none());
    for flags in [2, 0] {
        // MSG_PEEK, then consume
        let mut buf = [0];
        let (_, _, files) = reader.receive_msg(&mut buf, flags).unwrap();
        assert_eq!(buf, *b"b");
        let files = files.unwrap();
        assert_eq!(files.len(), 1);
        assert!(Arc::ptr_eq(&files[0].0, &file));
    }
    assert_eq!(Arc::strong_count(&file), 1);
}
