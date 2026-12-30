//! The streaming reader and dmesg have independent views of the same bytes.
//! Each count describes a suffix ending at the next write position.

pub(crate) struct LogBuffer<const N: usize> {
    bytes: [u8; N],
    end: usize,
    unread: usize,
    visible: usize,
    level: u8,
    saved_level: Option<u8>,
}

impl<const N: usize> LogBuffer<N> {
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            end: 0,
            unread: 0,
            visible: 0,
            level: 8,
            saved_level: None,
        }
    }

    fn push(&mut self, data: &[u8]) {
        let first = data.len().min(N - self.end);
        self.bytes[self.end..self.end + first].copy_from_slice(&data[..first]);
        self.bytes[..data.len() - first].copy_from_slice(&data[first..]);
        self.end = (self.end + data.len()) % N;
        self.unread += data.len();
        self.visible += data.len();
    }

    pub fn append(&mut self, prefix: &[u8], text: &str) {
        for line in text.split_terminator('\n') {
            let line = &line.as_bytes()[..line.len().min(N - prefix.len() - 1)];
            let space = N - prefix.len() - line.len() - 1;
            // Evict whole old lines. A streaming reader can already be
            // partway through the oldest one.
            let mut kept = self.unread.max(self.visible);
            while kept > space {
                loop {
                    let byte = self.bytes[(self.end + N - kept) % N];
                    kept -= 1;
                    if byte == b'\n' {
                        break;
                    }
                }
            }
            self.unread = self.unread.min(kept);
            self.visible = self.visible.min(kept);
            self.push(prefix);
            self.push(line);
            self.push(b"\n");
        }
    }

    fn copy(&self, behind: usize, dst: &mut [u8]) {
        let start = (self.end + N - behind) % N;
        let first = dst.len().min(N - start);
        let (a, b) = dst.split_at_mut(first);
        a.copy_from_slice(&self.bytes[start..start + first]);
        b.copy_from_slice(&self.bytes[..b.len()]);
    }

    pub fn unread(&self) -> usize {
        self.unread
    }

    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.unread);
        self.copy(self.unread, &mut dst[..n]);
        self.unread -= n;
        n
    }

    pub fn read_all(&mut self, dst: &mut [u8], clear: bool) -> usize {
        let n = dst.len().min(self.visible);
        self.copy(n, &mut dst[..n]);
        if clear {
            self.clear();
        }
        n
    }

    pub fn clear(&mut self) {
        self.visible = 0;
    }

    pub fn console_enabled(&self, priority: u8) -> bool {
        priority < self.level
    }

    pub fn console_off(&mut self) {
        self.saved_level.get_or_insert(self.level);
        self.level = 1;
    }

    pub fn console_on(&mut self) {
        if let Some(level) = self.saved_level.take() {
            self.level = level;
        }
    }

    pub fn set_level(&mut self, level: u8) {
        self.saved_level = None;
        self.level = level;
    }
}

#[cfg(test)]
mod tests {
    use super::LogBuffer;

    #[test]
    fn wrap_evicts_complete_lines_and_clamps_slow_readers() {
        let mut log = LogBuffer::<16>::new();
        let mut out = [0; 16];
        log.append(b"<6>", "one\ntwo\n");
        assert_eq!(log.read(&mut out[..2]), 2);
        log.append(b"<4>", "four");
        assert_eq!(log.read_all(&mut out, false), 15);
        assert_eq!(&out[..15], b"<6>two\n<4>four\n");
        assert_eq!(log.read(&mut out), 15);
        assert_eq!(&out[..15], b"<6>two\n<4>four\n");
        log.append(b"<3>", "0123456789abcdef");
        assert_eq!(log.read_all(&mut out, false), 16);
        assert_eq!(&out, b"<3>0123456789ab\n");
    }

    #[test]
    fn snapshots_and_stream_are_independent() {
        let mut log = LogBuffer::<32>::new();
        let mut out = [0; 32];
        log.append(b"<6>", "one");
        assert_eq!(log.read(&mut out[..3]), 3);
        assert_eq!(log.read_all(&mut out[..2], true), 2);
        assert_eq!(&out[..2], b"e\n");
        assert_eq!(log.unread(), 4);
        log.append(b"<4>", "two");
        assert_eq!(log.read_all(&mut out, false), 7);
        assert_eq!(&out[..7], b"<4>two\n");
        assert_eq!(log.read(&mut out), 11);
        assert_eq!(&out[..11], b"one\n<4>two\n");
        assert_eq!(log.read_all(&mut out, false), 7);
        assert_eq!(log.unread(), 0);
    }

    #[test]
    fn console_control_preserves_the_log() {
        let mut log = LogBuffer::<32>::new();
        log.set_level(4);
        log.console_off();
        log.console_off();
        assert!(!log.console_enabled(3));
        log.append(b"<6>", "one");
        log.console_on();
        assert!(log.console_enabled(3));
        assert!(!log.console_enabled(4));
        assert_eq!(log.unread(), 7);
        log.console_off();
        log.set_level(8);
        log.console_on();
        assert!(log.console_enabled(7));
    }
}
