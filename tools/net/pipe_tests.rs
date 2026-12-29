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
