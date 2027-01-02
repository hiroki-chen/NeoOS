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
fn ready_io_defers_one_wakeup_and_leaves_multiple_waiters_registered() {
    let (reader, writer) = PipeEnd::pair();
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    // Grow the queue on the normal path. The short path cannot allocate.
    assert!(writer.try_ready(true, &mut [1]).is_none());
    assert_eq!(ready(writer.write(&[2], false)), Ok(1));
    let mut byte = [0];
    assert!(matches!(
        reader.try_ready(false, &mut byte),
        Some((1, None))
    ));
    assert_eq!(byte, [2]);
    assert!(reader.try_ready(false, &mut byte).is_none());
    {
        let mut wait = pin!(reader.read(&mut byte, false));
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        let (n, peer) = writer.try_ready(true, &mut [3]).unwrap();
        assert_eq!(n, 1);
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        peer.unwrap().wake();
        assert_eq!(count.0.swap(0, Ordering::Relaxed), 1);
        assert_eq!(wait.poll(&mut cx), Poll::Ready(Ok(1)));
    }
    assert_eq!(byte, [3]);
    let mut other = [0];
    let mut a = pin!(reader.read(&mut byte, false));
    let mut b = pin!(reader.read(&mut other, false));
    assert!(a.as_mut().poll(&mut cx).is_pending());
    assert!(b.as_mut().poll(&mut cx).is_pending());
    assert!(writer.try_ready(true, &mut [4, 5]).is_none());
    assert_eq!(reader.available(), 0);
    assert_eq!(ready(writer.write(&[4, 5], false)), Ok(2));
    assert_eq!(count.0.load(Ordering::Relaxed), 2);
    assert_eq!(a.poll(&mut cx), Poll::Ready(Ok(1)));
    assert_eq!(b.poll(&mut cx), Poll::Ready(Ok(1)));
}

#[test]
fn ready_io_preserves_atomic_writes_and_broken_pipe_handling() {
    let (reader, writer) = PipeEnd::pair();
    assert_eq!(ready(writer.write(&vec![0; CAPACITY], false)), Ok(CAPACITY));
    assert_eq!(ready(reader.discard(1, false)), Ok(1));
    assert!(writer.try_ready(true, &mut [1, 2]).is_none());
    assert_eq!(reader.available(), CAPACITY - 1);
    assert!(matches!(
        reader.try_ready(false, &mut [0; 2]),
        Some((2, None))
    ));
    assert!(matches!(
        writer.try_ready(true, &mut [1, 2, 3]),
        Some((3, None))
    ));
    assert_eq!(ready(reader.discard(CAPACITY - 3, false)), Ok(CAPACITY - 3));
    let mut bytes = [0; 4];
    assert!(matches!(
        reader.try_ready(false, &mut bytes),
        Some((3, None))
    ));
    assert_eq!(bytes, [1, 2, 3, 0]);
    drop(reader);
    assert!(writer.try_ready(true, &mut [7]).is_none());
    assert_eq!(ready(writer.write(&[7], false)), Err(Errno::EPIPE));
}

#[test]
fn last_close_wakes_reader_and_cancellation_removes_waiter() {
    let (reader, writer) = PipeEnd::pair();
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
    let (reader, writer) = PipeEnd::pair();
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
    let (reader, writer) = PipeEnd::pair();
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
    let (reader, writer) = PipeEnd::pair();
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

/// The inode of a FIFO on a disk.
fn fifo(inode: usize) -> Arc<dyn crate::vfs::Inode> {
    let (reader, _) = PipeEnd::pair();
    let meta = crate::pipe::Node::new(inode, 0, 0, &reader);
    let meta = crate::vfs::Inode::metadata(&meta).unwrap();
    Arc::new(crate::vfs::Anonymous(meta))
}

#[test]
fn anonymous_pipes_open_again_without_waiting() {
    let (reader, writer) = PipeEnd::pair();
    let node = Arc::new(crate::pipe::Node::new(7, 0, 0, &reader));
    let open = |read, write| ready(PipeEnd::open_fifo(node.clone(), read, write, false)).unwrap();
    assert_eq!(ready(writer.write(b"ab", true)), Ok(2));
    let second = open(true, false);
    let mut byte = [0];
    assert_eq!(ready(second.read(&mut byte, true)), Ok(1));
    assert_eq!(ready(reader.read(&mut byte, true)), Ok(1));
    assert_eq!(byte, *b"b");
    // Each open end counts.
    let more = open(false, true);
    drop(writer);
    assert!(!second.readiness().1);
    drop(more);
    assert!(second.readiness().1);
    assert_eq!(ready(second.read(&mut byte, true)), Ok(0));
    let last = open(false, true);
    drop((reader, second));
    assert_eq!(ready(last.write(b"x", true)), Err(Errno::EPIPE));
    // Without any end there is nothing to wait for, as in Linux.
    drop(last);
    let reader = open(true, false);
    assert!(reader.readiness().1);
}

#[test]
fn fifo_multiple_opens_eof_reconnect_and_last_close() {
    let node = fifo(101);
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
    let node = fifo(102);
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

#[test]
fn descriptor_replacement_is_atomic_and_fork_slots_are_private() {
    use crate::{fd::FdTable, fs::file::FileObject};
    let files = FdTable::new(Default::default());
    let a = FileObject(Arc::new(()));
    let b = FileObject(Arc::new(()));
    assert!(files.install(5, a.clone()).is_none());
    let child = files.fork();
    let pinned = files.pin(5).unwrap();
    let epoch = files.generation();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0..4096 {
                let replacement = if i % 2 == 0 { &a } else { &b };
                assert!(files.install(5, replacement.clone()).is_some());
            }
        });
        for _ in 0..4096 {
            let desc = files.pin(5).unwrap();
            assert!(Arc::ptr_eq(&a.0, &desc.0) || Arc::ptr_eq(&b.0, &desc.0));
        }
    });
    assert_ne!(files.generation(), epoch);
    assert!(Arc::ptr_eq(&child.pin(5).unwrap().0, &a.0));
    assert!(Arc::ptr_eq(&files.remove(5).unwrap().0, &b.0));
    assert!(Arc::ptr_eq(&pinned.0, &a.0));
    assert!(matches!(files.pin(5), Err(Errno::EBADF)));
    child.clear();
    assert!(child.read().is_empty());
}

#[test]
fn cached_pipe_checks_bounds_direction_and_close_even_with_a_live_dup() {
    use crate::{fd::FdTable, fd::IoCache, fs::file::FileObject};
    let files = FdTable::new(Default::default());
    files.install(5, FileObject(Arc::new(())));
    let (reader, writer) = PipeEnd::pair();
    let mut cache = IoCache::default();
    let epoch = || files.generation();
    let lookup = || Some(crate::fd::Ready::Pipe(writer.clone()));
    assert!(cache.pin(true, 5, 80, 8, epoch, lookup).is_some());
    assert!(cache.pin(true, 5, 80, 4, epoch, || panic!()).is_some());
    assert!(cache.pin(false, 5, 80, 4, epoch, || None).is_none());
    assert!(cache.pin(true, 5, 80, 9, epoch, || None).is_none());
    assert!(cache.pin(true, 5, 81, 4, epoch, || None).is_none());
    assert!(cache.pin(true, 6, 80, 4, epoch, || None).is_none());
    files.remove(5).unwrap();
    files.install(5, FileObject(Arc::new(())));
    assert!(cache.pin(true, 5, 80, 8, epoch, || panic!()).is_none());
    drop(writer);
    assert_eq!(ready(reader.read(&mut [0], false)), Ok(0));
}

#[test]
fn eventfd_ready_io_shares_semaphore_overflow_and_edge_state() {
    use crate::{
        fs::{epoll::EdgeSource, eventfd::EventFd},
        sys::PollEvents,
    };
    let event = EventFd::new(0, true);
    let mask = PollEvents::IN.bits();
    let mut val = [0; 8];
    assert!(event.try_ready(false, &mut val).is_none());
    let initial = event.edge(mask);
    assert!(event.try_ready(true, &mut u64::MAX.to_ne_bytes()).is_none());
    assert_eq!(initial, event.edge(mask));
    assert!(event.try_ready(true, &mut 2u64.to_ne_bytes()).is_some());
    assert_ne!(initial.1, event.edge(mask).1);
    assert!(event.try_ready(false, &mut val).is_some());
    assert_eq!(u64::from_ne_bytes(val), 1);
    assert_eq!(ready(event.read(&mut val, true)), Ok(8));
    assert_eq!(u64::from_ne_bytes(val), 1);
    assert_eq!(ready(event.read(&mut val, true)), Err(Errno::EAGAIN));
    let event = EventFd::new(0, false);
    let max = u64::MAX - 1;
    assert_eq!(ready(event.write(&max.to_ne_bytes(), true)), Ok(8));
    assert!(event.try_ready(true, &mut 1u64.to_ne_bytes()).is_none());
    assert!(event.try_ready(false, &mut val).is_some());
    assert_eq!(u64::from_ne_bytes(val), max);
}

#[test]
fn independent_ready_pipes_reuse_one_lookup_per_direction() {
    use crate::fd::Ready;
    use crate::fd::{FdTable, IoCache};
    let table = FdTable::new(Default::default());
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for id in 0..4 {
            let table = &table;
            let start = &start;
            scope.spawn(move || {
                let (reader, writer) = PipeEnd::pair();
                assert_eq!(ready(writer.write(&[0], false)), Ok(1));
                assert_eq!(ready(reader.discard(1, false)), Ok(1));
                let mut cache = IoCache::default();
                let mut lookups = 0;
                start.wait();
                for i in 0..4096 {
                    for write in [true, false] {
                        let endpoint = if write { &writer } else { &reader };
                        let fd = (2 * id + write as usize) as u64;
                        let inode = cache
                            .pin(
                                write,
                                fd,
                                128,
                                1,
                                || table.generation(),
                                || {
                                    lookups += 1;
                                    Some(Ready::Pipe(endpoint.clone()))
                                },
                            )
                            .unwrap();
                        let Ready::Pipe(end) = inode else {
                            panic!("expected pipe")
                        };
                        let mut buf = [if write { i as u8 } else { 0 }];
                        assert!(matches!(end.try_ready(write, &mut buf), Some((1, None))));
                        assert_eq!(buf[0], i as u8);
                    }
                }
                assert_eq!(lookups, 2);
            });
        }
    });
}
