use crate::{
    error::Errno,
    pipe::{PipeEnd, CAPACITY},
};
use std::{
    future::Future,
    pin::pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll, Wake, Waker},
};

#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn ready<T>(f: impl Future<Output = T>) -> T {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("unexpected blocking I/O"),
    }
}

#[test]
fn last_close_wakes_reader_and_cancellation_removes_waiter() {
    let (reader, writer) = PipeEnd::pair(1);
    let other = writer.clone();
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let mut byte = [0];
    {
        let mut cancelled = pin!(reader.read(&mut byte, false));
        assert!(cancelled.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(Arc::strong_count(&count), 2);
    let mut read = pin!(reader.read(&mut byte, false));
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    drop(writer);
    assert_eq!(count.0.load(Ordering::Relaxed), 0);
    drop(other);
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
    assert_eq!(read.poll(&mut cx), Poll::Ready(Ok(0)));
}

#[test]
fn discard_wakes_writers_and_waits_for_data_or_eof() {
    let (reader, writer) = PipeEnd::pair(10);
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    assert_eq!(ready(writer.discard(1, false)), Err(Errno::EBADF));
    assert_eq!(ready(reader.discard(0, false)), Ok(0));
    assert_eq!(ready(reader.discard(1, true)), Err(Errno::EAGAIN));
    let mut drain = pin!(reader.discard(4096, false));
    assert!(drain.as_mut().poll(&mut cx).is_pending());
    assert_eq!(ready(writer.write(&vec![1; CAPACITY], false)), Ok(CAPACITY));
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
    {
        let mut write = pin!(writer.write(b"x", false));
        assert!(write.as_mut().poll(&mut cx).is_pending());
        assert_eq!(drain.poll(&mut cx), Poll::Ready(Ok(4096)));
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        assert_eq!(write.poll(&mut cx), Poll::Ready(Ok(1)));
    }
    assert_eq!(
        ready(reader.discard(usize::MAX, false)),
        Ok(CAPACITY - 4095)
    );
    let mut eof = pin!(reader.discard(1, false));
    assert!(eof.as_mut().poll(&mut cx).is_pending());
    drop(writer);
    assert_eq!(eof.poll(&mut cx), Poll::Ready(Ok(0)));
}

#[test]
fn atomic_write_waits_for_space_and_wraps_in_order() {
    let (reader, writer) = PipeEnd::pair(2);
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let mut data = vec![1; CAPACITY];
    assert_eq!(ready(writer.write(&data, false)), Ok(CAPACITY));
    let mut write = pin!(writer.write(&[2; 4096], false));
    assert!(write.as_mut().poll(&mut cx).is_pending());
    assert_eq!(ready(reader.read(&mut data[..4095], false)), Ok(4095));
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
    assert!(write.as_mut().poll(&mut cx).is_pending());
    assert_eq!(reader.available(), CAPACITY - 4095);
    assert_eq!(ready(reader.read(&mut data[..1], false)), Ok(1));
    assert_eq!(count.0.load(Ordering::Relaxed), 2);
    assert_eq!(write.poll(&mut cx), Poll::Ready(Ok(4096)));
    assert_eq!(ready(reader.read(&mut data, false)), Ok(CAPACITY));
    assert!(data[..CAPACITY - 4096].iter().all(|&v| v == 1));
    assert!(data[CAPACITY - 4096..].iter().all(|&v| v == 2));
}

#[test]
fn blocked_writer_sees_broken_pipe_on_reader_close() {
    let (reader, writer) = PipeEnd::pair(3);
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    assert_eq!(ready(writer.write(&vec![0; CAPACITY], false)), Ok(CAPACITY));
    let mut write = pin!(writer.write(b"data", false));
    assert!(write.as_mut().poll(&mut cx).is_pending());
    drop(reader);
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
    assert_eq!(write.poll(&mut cx), Poll::Ready(Err(Errno::EPIPE)));
}

#[test]
fn fifo_multiple_opens_eof_reconnect_and_last_close() {
    let node = PipeEnd::pair(101).0;
    let open = |read, write| ready(PipeEnd::open_fifo(node.clone(), read, write, true));
    assert!(matches!(open(false, true), Err(Errno::ENXIO)));
    let reader = open(true, false).unwrap();
    let mut byte = [0];
    assert!(!reader.readiness().1);
    assert_eq!(ready(reader.read(&mut byte, true)), Ok(0));
    let first = open(false, true).unwrap();
    let second = open(false, true).unwrap();
    drop(first);
    assert_eq!(ready(reader.read(&mut byte, true)), Err(Errno::EAGAIN));
    assert_eq!(ready(second.write(b"x", true)), Ok(1));
    drop(second);
    assert!(reader.readiness().1);
    assert_eq!(ready(reader.read(&mut byte, true)), Ok(1));
    assert_eq!(byte, *b"x");
    assert_eq!(ready(reader.read(&mut byte, true)), Ok(0));
    let both = open(true, true).unwrap();
    assert!(!reader.readiness().1);
    assert_eq!(ready(both.write(b"y", true)), Ok(1));
    drop(reader);
    drop(both);
    let reopened = open(true, true).unwrap();
    assert_eq!(reopened.available(), 0);
    assert_eq!(ready(reopened.write(b"z", true)), Ok(1));
    assert_eq!(ready(reopened.read(&mut byte, true)), Ok(1));
    assert_eq!(byte, *b"z");
}

#[test]
fn fifo_blocking_open_observes_short_lived_peer_and_cancellation() {
    let node = PipeEnd::pair(102).0;
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let open = |read| PipeEnd::open_fifo(node.clone(), read, !read, false);
    {
        let mut cancelled = pin!(open(true));
        assert!(cancelled.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(Arc::strong_count(&count), 2);
    for read in [true, false] {
        let mut pending = pin!(open(read));
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        drop(ready(open(!read)).unwrap());
        assert_eq!(count.0.swap(0, Ordering::Relaxed), 1);
        let end = ready(pending).unwrap();
        if read {
            assert!(end.readiness().1);
        } else {
            assert_eq!(ready(end.write(b"x", false)), Err(Errno::EPIPE));
        }
    }
}
