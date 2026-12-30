use super::{Options, Result, MAC};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

impl Options {
    /// QEMU user networking forwards DNS through this virtual address.
    pub fn resolver(&self) -> Option<&'static str> {
        (!MAC && !self.tap && !self.no_net).then_some("192.168.179.3")
    }

    pub fn firmware(&self) -> PathBuf {
        if let Some(path) = env::var_os("UEFI") {
            return super::absolute(path);
        }
        let candidates = if MAC {
            [
                "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
                "/usr/local/share/qemu/edk2-x86_64-code.fd",
            ]
        } else {
            [
                "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "/usr/share/OVMF/OVMF_CODE.fd",
            ]
        };
        candidates
            .iter()
            .find(|p| Path::new(p).is_file())
            .unwrap_or(&candidates[0])
            .into()
    }

    fn qemu_cmd(&self) -> Command {
        let mut cmd = Command::new("qemu-system-x86_64");
        let firmware = self.firmware();
        // QEMU stores the firmware snapshot and writable FAT overlay in
        // /var/tmp by default. Keep them in our writable work directory.
        if env::var_os("TMPDIR").is_none() {
            cmd.env("TMPDIR", &self.work);
        }
        cmd.current_dir(&self.work).arg("-drive").arg(format!(
            "if=pflash,format=raw,readonly=on,file={}",
            firmware.display()
        ));
        if let Some(name) = firmware.file_name().and_then(|name| name.to_str()) {
            let vars = firmware.with_file_name(name.replace("OVMF_CODE", "OVMF_VARS"));
            if vars != firmware && vars.is_file() {
                cmd.arg("-drive").arg(format!(
                    "if=pflash,format=raw,snapshot=on,file={}",
                    vars.display()
                ));
            }
        }
        cmd.args([
            "-drive",
            "format=raw,file=fat:rw:esp",
            "-display",
            "none",
            // OVMF probes the optional TPM at 0xfed40000 before boot.
            // Retain guest MMIO diagnostics separately from COM1 and
            // leave QEMU startup failures on stderr.
            "-D",
            "qemu.log",
            "-d",
            "guest_errors",
            "-serial",
            "mon:stdio",
            "-echr",
            "29", // Ctrl+] leaves Ctrl+A available to ash.
            // Supply EFI_RNG_PROTOCOL even on hosts without RDSEED/RDRAND.
            "-device",
            "virtio-rng-pci",
            "-smp",
            &format!(
                "cores={}",
                self.cpus.map_or(if self.tcg { 1 } else { 32 }, |n| n.get())
            ),
            "-m",
            &format!(
                "{}G",
                self.memory_gib
                    .map_or(if self.tcg { 1 } else { 8 }, |n| n.get())
            ),
            "-rtc",
            "clock=vm,base=localtime",
            "-drive",
        ])
        .arg(format!(
            "format=qcow2,file={},media=disk,cache=writeback,id=fsimg,if=none",
            self.disk
        ))
        .args([
            "-device",
            "ahci,id=ahci0",
            "-device",
            "ide-hd,drive=fsimg,bus=ahci0.0",
        ]);
        if self.tcg {
            // OVMF can otherwise expose a terabyte-sized PCI MMIO window
            // which the loader would map one page at a time under TCG.
            cmd.args([
                "-accel",
                "tcg",
                "-cpu",
                "max,phys-bits=34",
                "-fw_cfg",
                "name=opt/ovmf/X-PciMmio64Mb,string=0",
            ]);
        } else if MAC {
            cmd.args(["-accel", "hvf", "-machine", "type=q35", "-cpu", "host"]);
        } else {
            cmd.args(["-enable-kvm", "-cpu", "host"]);
        }
        if self.no_net {
            cmd.args(["-nic", "none"]);
        } else if MAC {
            cmd.args(["-nic", "vmnet-host,mac=52:54:00:12:34:57,model=e1000e"]);
        } else {
            let mut net = if self.tap {
                String::from("tap,id=net0,ifname=tap0,script=no,downscript=no")
            } else {
                // Match IP_CIDR_TAP and IP_GATEWAY_TAP in the guest driver.
                format!(
                    "user,id=net0,net=192.168.179.0/24,host=192.168.179.1,dns={}",
                    self.resolver().unwrap()
                )
            };
            if let Some((host, guest)) = self.forward {
                net.push_str(&format!(
                    ",hostfwd=tcp:127.0.0.1:{host}-192.168.179.233:{guest}"
                ));
            }
            cmd.arg("-netdev")
                .arg(net)
                .args(["-device", "e1000e,netdev=net0,mac=52:54:00:12:34:57"]);
            if !self.tap && !self.tcg {
                // With KVM a vCPU can submit a packet while QEMU's main
                // loop is asleep. Hand guest packets to slirp on the main
                // loop promptly for ICMP. At 500 us a TCP download spends
                // a large fraction of a window waiting for ACKs. At 200 us
                // we still batch small packets and wake slirp promptly.
                cmd.args([
                    "-object",
                    "filter-buffer,id=slirp-rx,netdev=net0,queue=rx,interval=200",
                ]);
            }
        }
        if self.monitor {
            cmd.args(["-monitor", "telnet:127.0.0.1:23333,server=on,wait=off"]);
        }
        if self.debug {
            cmd.args(["-gdb", "tcp:127.0.0.1:1234", "-S"]);
        }
        cmd
    }

    pub fn qemu(&self) -> Result {
        if !self.dry {
            if !self.firmware().is_file() {
                return Err("missing UEFI firmware, set UEFI to the firmware path".into());
            }
            let disk = self.work.join(&self.disk);
            if !disk.symlink_metadata().is_ok_and(|m| m.is_file()) {
                return Err(format!("expected a regular QCOW2 file at {}", disk.display()).into());
            }
        }
        if self.debug {
            let kernel = self.kernel_binary();
            eprintln!(
                "In another terminal: gdb '{}' -ex 'target remote :1234'",
                kernel.display()
            );
        }
        let mut command = self.qemu_cmd();
        eprintln!(
            "Console on COM1. Ctrl+] then x to exit. Kernel log at {}. QEMU log at {}",
            self.work.join("kernel.log").display(),
            self.work.join("qemu.log").display()
        );
        #[cfg(unix)]
        if !self.dry && console::size().is_some() {
            return console::run(self, command);
        }
        self.run(command.args(["-serial", "file:kernel.log"]))
    }
}

#[cfg(unix)]
mod console {
    use super::*;
    use std::{
        io::{Read, Write},
        os::{
            fd::AsRawFd,
            unix::{net::UnixStream, process::CommandExt},
        },
        time::Duration,
    };

    // Avoid a host dependency for these two Unix operations. Linux x86-64
    // and Darwin use the same four native u16 fields for struct winsize.
    unsafe extern "C" {
        fn ioctl(fd: i32, request: std::os::raw::c_ulong, ...) -> i32;
        fn fcntl(fd: i32, command: i32, ...) -> i32;
    }

    pub(super) fn size() -> Option<[u16; 4]> {
        let request = if MAC { 0x40087468 } else { 0x5413 };
        let mut size = [0u16; 4];
        let ok = unsafe { ioctl(0, request, size.as_mut_ptr()) };
        (ok == 0 && size[0] != 0 && size[1] != 0).then_some(size)
    }

    fn forward(mut host: UnixStream) -> std::io::Result<()> {
        // QEMU writes the logs to kernel.log. Drain its stream, sending
        // resize frames only when the size changes or the guest boots.
        host.set_read_timeout(Some(Duration::from_millis(150)))?;
        let mut previous = None;
        let mut buf = [0; 4096];
        loop {
            match host.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) if buf[..n].contains(&5) => previous = None,
                Ok(_) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
            if let Some(current) = size().filter(|s| Some(*s) != previous) {
                // Dedicated COM2 RX protocol, never interpreted as keypresses.
                let mut packet = *b"WS\0\0\0\0\0\0\0\0";
                for (dst, value) in packet[2..].as_chunks_mut::<2>().0.iter_mut().zip(current) {
                    *dst = value.to_le_bytes();
                }
                host.write_all(&packet)?;
                previous = Some(current);
            }
        }
    }

    pub(super) fn run(opts: &Options, mut command: Command) -> Result {
        let (host, guest) = UnixStream::pair()?;
        let fd = guest.as_raw_fd();
        command
            .arg("-chardev")
            .arg(format!("socket,id=log,fd={fd},logfile=kernel.log"))
            .args(["-serial", "chardev:log"]);
        // Only the QEMU child inherits this endpoint. fcntl is async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                if fcntl(fd, 2, 0) < 0 {
                    // F_SETFD, clear FD_CLOEXEC
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let worker = std::thread::spawn(move || forward(host));
        let result = opts.run(&mut command);
        drop(guest);
        if let Ok(Err(err)) = worker.join() {
            if result.is_ok()
                && !matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                )
            {
                eprintln!("terminal resize: {err}");
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_build_resources() {
        let parse = |args: &[&str]| Options::parse("run", args.iter().map(|s| s.to_string()));
        for (args, cores, ram) in [
            (&[][..], "cores=32", "8G"),
            (&["--tcg"][..], "cores=1", "1G"),
            (
                &["--cpus", "36", "--memory-gib", "16"][..],
                "cores=36",
                "16G",
            ),
        ] {
            let cmd = parse(args).unwrap().qemu_cmd();
            let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
            assert!(args.windows(2).any(|pair| pair == ["-smp", cores]));
            assert!(args.windows(2).any(|pair| pair == ["-m", ram]));
        }
        assert!(parse(&["--cpus", "0"]).is_err());
        assert!(parse(&["--memory-gib", "0"]).is_err());
        assert!(parse(&["--cpus", "36", "--tcg"]).is_err());
    }

    #[test]
    fn guest_diagnostics_are_kept_separate_from_the_console() {
        for args in [vec!["--no-net"], vec!["--tcg", "--no-net"]] {
            let opts = Options::parse("run", args.into_iter().map(String::from)).unwrap();
            let cmd = opts.qemu_cmd();
            let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
            assert!(args.windows(2).any(|pair| pair == ["-D", "qemu.log"]));
            assert!(args.windows(2).any(|pair| pair == ["-d", "guest_errors"]));
            assert!(args.windows(2).any(|pair| pair == ["-serial", "mon:stdio"]));
            assert!(args
                .windows(2)
                .any(|pair| pair == ["-device", "virtio-rng-pci"]));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_network_is_unprivileged_with_optional_local_forwarding() {
        let opts = Options::parse(
            "run",
            ["--forward", "18080:8080"].map(String::from).into_iter(),
        )
        .unwrap();
        let cmd = opts.qemu_cmd();
        assert!(cmd.get_args().any(|a|a == "user,id=net0,net=192.168.179.0/24,host=192.168.179.1,dns=192.168.179.3,hostfwd=tcp:127.0.0.1:18080-192.168.179.233:8080"));
        assert_eq!(opts.resolver(), Some("192.168.179.3"));
        let offline = Options::parse("run", ["--no-net"].map(String::from).into_iter()).unwrap();
        assert_eq!(offline.resolver(), None);
        let tap = Options::parse("run", ["--tap"].map(String::from).into_iter()).unwrap();
        assert_eq!(tap.resolver(), None);
        let tcg = Options::parse("run", ["--tcg"].map(String::from).into_iter()).unwrap();
        let buffered = |o: &Options| {
            o.qemu_cmd()
                .get_args()
                .any(|a| a.to_string_lossy().starts_with("filter-buffer,"))
        };
        assert!(cmd
            .get_args()
            .any(|a| { a == "filter-buffer,id=slirp-rx,netdev=net0,queue=rx,interval=200" }));
        assert!(!buffered(&offline) && !buffered(&tap) && !buffered(&tcg));
        assert!(tap
            .qemu_cmd()
            .get_args()
            .any(|a| a == "tap,id=net0,ifname=tap0,script=no,downscript=no"));
        for args in [
            ["--no-net", "--forward", "1:2"],
            ["--tap", "--forward", "1:2"],
            ["--tcg", "--forward", "1:0"],
        ] {
            assert!(Options::parse("run", args.map(String::from).into_iter()).is_err());
        }
    }

    #[test]
    fn debug_is_local_and_software_mode_needs_neither_tap_nor_kvm() {
        let opts =
            Options::parse("debug", ["--tcg", "--no-net"].map(String::from).into_iter()).unwrap();
        let cmd = opts.qemu_cmd();
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        assert!(args.contains(&"tcp:127.0.0.1:1234"));
        assert!(args.contains(&"-S"));
        assert!(args.contains(&"tcg"));
        assert!(args.contains(&"max,phys-bits=34"));
        assert!(args.contains(&"name=opt/ovmf/X-PciMmio64Mb,string=0"));
        assert!(args.contains(&"none"));
        assert!(!args.contains(&"-enable-kvm"));
        assert!(!args.contains(&"-netdev"));
    }
}
