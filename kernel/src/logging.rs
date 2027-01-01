//! Kernel diagnostics for the serial console and syslog(2).

mod buffer;

use crate::{
    arch::{
        cpu::{cpu_id, CPU_FREQUENCY},
        interrupt::timer::monotonic,
        io::write_serial,
    },
    error::{Errno, KResult},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    time::SystemTime,
    LOG_LEVEL,
};
use alloc::string::{String, ToString};
use buffer::LogBuffer;
use core::{
    fmt::{self, Write},
    time::Duration,
};
use log::{Level, LevelFilter, Log, Metadata, Record};

pub const BANNER: &str = include_str!("./banner.txt");
pub const VERSION: Option<&str> = option_env!("CARGO_PKG_VERSION");
pub const META: &str = include_str!("../meta");
pub(crate) const RING_BUF_LEN: usize = 64 * 1024;
pub(crate) static RING_BUFFER: Mutex<LogBuffer<RING_BUF_LEN>> = Mutex::new(LogBuffer::new());
// Order concurrent emitters without making readers wait for serial I/O.
static LOG_LINE: Mutex<String> = Mutex::new(String::new());

struct EnvLogger;

impl Log for EnvLogger {
    fn enabled(&self, _metadata: &Metadata) -> bool {
        true
    }

    fn flush(&self) {}

    fn log(&self, record: &Record) {
        let (priority, color) = match record.level() {
            Level::Error => (3, 31),
            Level::Warn => (4, 33),
            Level::Info => (6, 37),
            Level::Debug => (7, 32),
            Level::Trace => (7, 36),
        };
        emit(
            priority,
            &record.args().to_string(),
            Some((record.level(), color)),
        );
    }
}

// The first boot messages precede TSC calibration. Keep color escapes on
// the serial port and prefix each raw log line with the syslog priority.
fn emit(priority: u8, message: &str, style: Option<(Level, u8)>) {
    let mut line = LOG_LINE.lock();
    let time = if CPU_FREQUENCY.get().is_some() {
        monotonic()
    } else {
        Duration::ZERO
    };
    line.clear();
    write!(
        line,
        "<{}>[{:>5}.{:06}] [#{}] ",
        priority,
        time.as_secs(),
        time.subsec_micros(),
        cpu_id()
    )
    .unwrap();
    {
        let mut log = RING_BUFFER.lock();
        log.append(line.as_bytes(), message);
        if !log.console_enabled(priority) {
            return;
        }
    }
    if let Some((level, color)) = style {
        line.clear();
        write!(
            line,
            "\x1b[{}m{} [{:>5}][#{}] {}\n\x1b[0m",
            color,
            SystemTime::now(),
            level,
            cpu_id(),
            message
        )
        .unwrap();
        write_serial(1, line.as_bytes());
    } else {
        write_serial(1, message.as_bytes());
    }
}

/// Initializes the environment logger.
///
/// The logger relies on the [log](https://crates.io/crates/log) crate for providing all the logging macros.
pub fn init_env_logger() -> KResult<()> {
    static ENV_LOGGER: EnvLogger = EnvLogger;
    // Register this logger into `log`.
    if log::set_logger(&ENV_LOGGER).is_err() {
        return Err(Errno::EBUSY);
    }

    let max_level = match LOG_LEVEL.to_lowercase().as_str() {
        "error" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "info" => LevelFilter::Info,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        _ => LevelFilter::Off,
    };

    log::set_max_level(max_level);

    Ok(())
}

/// Prints the name of the function that invokes this macro.
#[macro_export]
macro_rules! function {
    () => {{
        fn f() {}
        fn type_name_of<T>(_: T) -> &'static str {
            core::any::type_name::<T>()
        }
        let name = type_name_of(f);
        &name[..name.len() - 3]
    }};
}

/// From std::println!
///
/// Prints to the standard output, with a newline.
///
/// On all platforms, the newline is the LINE FEED character (`\n`/`U+000A`) alone
/// (no additional CARRIAGE RETURN (`\r`/`U+000D`)).
///
/// This macro uses the same syntax as [`format!`], but writes to the standard output instead.
/// See [`std::fmt`] for more information.
///
/// The `println!` macro will lock the standard output on each call. If you call
/// `println!` within a hot loop, this behavior may be the bottleneck of the loop.
#[macro_export]
macro_rules! println {
    () => {
        print!("\n")
    };
    ($($arg:tt)*) => {{
        print!("{}\n", format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! kinfo {
    ($($arg:tt)*) => {{
        log::info!("[{}@L{}] {}", function!(), line!(), format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! kerror {
    ($($arg:tt)*) => {{
        log::error!("[{}@L{}] {}", function!(), line!(), format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! kdebug {
    ($($arg:tt)*) => {{
        log::debug!("[{}@L{}] {}", function!(), line!(), format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! ktrace {
    ($($arg:tt)*) => {{
        log::trace!("[{}@L{}] {}", function!(), line!(), format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! kwarn {
    ($($arg:tt)*) => {{
        log::warn!("[{}@L{}] {}", function!(), line!(), format_args!($($arg)*));
    }};
}

/// From std::print!
///
/// Prints to the standard output, *without* a newline.
///
/// Similar to its [`println!`] coutnerpart, this macro will also lock the output on each call.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        $crate::logging::print(format_args!($($arg)*));
    }};
}

pub(crate) fn print(args: fmt::Arguments) {
    emit(6, &args.to_string(), None);
}

/// Prints the kernel banner to the output.
pub fn print_banner() {
    println!("=====================================================");
    for s in BANNER.split('\n') {
        println!("{}", s);
    }

    println!("{}", META);
    println!("Kernel version: {}", VERSION.unwrap_or(""));
    println!("Kernel: NeoOS kernel in /esp/efi/boot/kernel.img");
    println!("=====================================================");
}
