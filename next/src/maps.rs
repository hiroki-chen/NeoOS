use neoos_next::trace::{COUNTERS, KEY_LEN};
use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
};

fn device(name: &OsStr) -> io::Result<String> {
    let name = name
        .to_str()
        .ok_or_else(|| io::Error::other("invalid trace name"))?;
    if !fs::read_to_string("/proc/next")?.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some(name) && fields.next() == Some("trace")
    }) {
        return Err(io::Error::other("trace program not loaded"));
    }
    Ok(format!("/dev/{name}"))
}

pub fn control(name: &OsStr, start: bool, pid: Option<&OsStr>) -> io::Result<()> {
    let value = match (start, pid) {
        (false, _) => u64::MAX,
        (true, None) => 0,
        (true, Some(pid)) => pid
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0 && n < u64::MAX)
            .ok_or_else(|| io::Error::other("invalid PID"))?,
    };
    fs::OpenOptions::new()
        .write(true)
        .open(device(name)?)?
        .write_all(&value.to_le_bytes())
}

pub fn dump(name: &OsStr) -> io::Result<()> {
    let bytes = fs::read(device(name)?)?;
    const HEADER: usize = 16 + COUNTERS * KEY_LEN;
    if bytes.len() <= HEADER || !(bytes.len() - HEADER).is_multiple_of(COUNTERS * 8) {
        return Err(io::Error::other("invalid trace map"));
    }
    let value = |s: &[u8]| u64::from_le_bytes(s[..8].try_into().unwrap());
    let status = if value(&bytes) == 0 {
        "stopped"
    } else {
        "running"
    };
    let pid = value(&bytes[8..]);
    let rows: Vec<_> = bytes[HEADER..]
        .as_chunks::<{ COUNTERS * 8 }>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, row)| row.iter().any(|&b| b != 0))
        .collect();
    println!("{} {status} pid={pid}", name.to_string_lossy());
    print!("{:<23} {:>16}", "counter", "total");
    for (cpu, _) in &rows {
        print!(" {:>16}", format!("cpu{cpu}"));
    }
    println!();
    for (i, key) in bytes[16..HEADER]
        .as_chunks::<KEY_LEN>()
        .0
        .iter()
        .enumerate()
    {
        if key[0] == 0 {
            break;
        }
        let key = std::str::from_utf8(key)
            .map_err(io::Error::other)?
            .trim_end_matches('\0');
        let values = rows.iter().map(|(_, row)| value(&row[i * 8..]));
        let sum: u128 = values.clone().map(u128::from).sum();
        print!("{key:<23} {sum:>16}");
        for n in values {
            print!(" {n:>16}");
        }
        println!();
    }
    Ok(())
}
