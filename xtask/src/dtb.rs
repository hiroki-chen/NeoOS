//! Device tree for booting the Apple kernel through m1n1. It is a skeleton:
//! m1n1 finds these nodes by name and fills in the framebuffer, the memory
//! range and the RAM disk from the firmware. Its loader refuses a tree
//! without the CPU, reserved memory, SoC and interrupt controller nodes.

struct Writer {
    structure: Vec<u8>,
    strings: Vec<u8>,
}

fn cells(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

impl Writer {
    fn token(&mut self, token: u32) {
        self.structure.extend(token.to_be_bytes());
    }

    fn pad(&mut self) {
        self.structure
            .resize(self.structure.len().next_multiple_of(4), 0);
    }

    fn prop(&mut self, name: &str, value: &[u8]) {
        self.token(3);
        self.token(value.len() as u32);
        self.token(self.strings.len() as u32);
        self.structure.extend(value);
        self.pad();
        self.strings.extend(name.bytes().chain([0]));
    }

    fn node(&mut self, name: &str, body: impl FnOnce(&mut Self)) {
        self.token(1);
        self.structure.extend(name.bytes().chain([0]));
        self.pad();
        body(self);
        self.token(2);
    }

    /// Cell counts for the unit addresses of the child nodes.
    fn bus(&mut self, address: u32, size: u32) {
        self.prop("#address-cells", &cells(&[address]));
        self.prop("#size-cells", &cells(&[size]));
    }
}

/// The 16-inch MacBook Pro with M5 Pro.
pub fn j716s() -> Vec<u8> {
    let mut dt = Writer {
        structure: Vec::new(),
        strings: Vec::new(),
    };
    dt.node("", |dt| {
        dt.bus(2, 2);
        dt.prop("compatible", b"apple,j716s\0apple,t6050\0");
        dt.prop("model", b"Apple MacBook Pro (16-inch, M5 Pro)\0");
        dt.node("chosen", |dt| {
            dt.bus(2, 2);
            dt.prop("ranges", b"");
            // Show what works before the shell starts.
            dt.prop("bootargs", b"/etc/selftest.sh\0");
            dt.node("framebuffer", |dt| {
                dt.prop("compatible", b"simple-framebuffer\0");
                dt.prop("reg", &[0; 16]);
                dt.prop("status", b"disabled\0");
            });
        });
        dt.node("aliases", |dt| {
            // m1n1 stores the MAC address there.
            dt.prop("wifi0", b"/soc/wifi@1cb0100000\0");
        });
        dt.node("cpus", |dt| dt.bus(2, 0));
        dt.node("memory", |dt| {
            dt.prop("device_type", b"memory\0");
            dt.prop("reg", &[0; 16]);
        });
        dt.node("reserved-memory", |dt| {
            dt.bus(2, 2);
            dt.prop("ranges", b"");
        });
        dt.node("soc", |dt| {
            dt.bus(2, 2);
            dt.prop("compatible", b"simple-bus\0");
            dt.prop("ranges", b"");
            // These are the CPU control, the mailbox and the FIFO data of the
            // MTP coprocessor. Linux describes them as four separate devices.
            dt.node("keyboard@294600000", |dt| {
                dt.prop("compatible", b"neoos,mtp-keyboard\0");
                let registers = [
                    [0x2, 0x9460_0000, 0, 0x4000],
                    [0x2, 0x9460_8000, 0, 0x4000],
                    [0x2, 0x94b3_4000, 0, 0x1000],
                ];
                dt.prop("reg", &cells(registers.as_flattened()));
            });
            // The CPU control, the mailbox and the memory of the SMC.
            dt.node("smc@28c600000", |dt| {
                dt.prop("compatible", b"neoos,smc\0");
                let registers = [
                    [0x2, 0x8c60_0000, 0, 0x4000],
                    [0x2, 0x8c60_8000, 0, 0x4000],
                    [0x2, 0x8de0_0000, 0, 0x14_0000],
                ];
                dt.prop("reg", &cells(registers.as_flattened()));
            });
            // The watchdog, and the bus to the chip that controls the power.
            dt.node("power@28836c000", |dt| {
                dt.prop("compatible", b"neoos,power\0");
                let registers = [[0x2, 0x8836_c000, 0, 0x4000], [0x2, 0x8a01_4000, 0, 0x4000]];
                dt.prop("reg", &cells(registers.as_flattened()));
            });
            // Everything on the way to the N1, which is behind port 0 of the
            // first PCIe controller. The driver defines the order.
            dt.node("wifi@1cb0100000", |dt| {
                dt.prop("compatible", b"neoos,n1\0");
                let registers = [
                    [0x2, 0x8090_0000, 0, 0x4000],   // power domains
                    [0x2, 0x9c00_0000, 0, 0x4000],   // GPIO pads
                    [0x1c, 0xb000_0000, 0, 0x1000],  // root port
                    [0x1c, 0xb010_0000, 0, 0x3000],  // N1, three functions
                    [0x4, 0x1400_0000, 0, 0x4000],   // controller
                    [0x4, 0x1700_4000, 0, 0x4000],   // clock
                    [0x4, 0x1702_0000, 0, 0x4000],   // PHY
                    [0x4, 0x1701_0000, 0, 0x1_0000], // lanes
                    [0x4, 0x1002_8000, 0, 0x4000],   // port
                    [0x4, 0x1798_0000, 0, 0x4000],   // PHY supply
                    [0x4, 0x1000_0000, 0, 0x4000],   // DART
                    [0xb, 0x8200_0000, 0, 0x3_0000], // N1, see loader.rs
                ];
                dt.prop("reg", &cells(registers.as_flattened()));
            });
            // The kernel has no driver yet. m1n1 only needs to find it.
            dt.node("interrupt-controller", |dt| {
                dt.prop("compatible", b"apple,t6050-aic3\0apple,t8122-aic3\0");
                dt.prop("interrupt-controller", b"");
                dt.prop("#interrupt-cells", &cells(&[3]));
                dt.prop("status", b"disabled\0");
            });
        });
    });
    dt.token(9);

    // The header is followed by an empty list of memory reservations.
    let (structure, strings) = (56, 56 + dt.structure.len());
    let header = [
        0xd00d_feed,
        strings + dt.strings.len(),
        structure,
        strings,
        40,
        17,
        16,
        0,
        dt.strings.len(),
        dt.structure.len(),
    ];
    let mut blob = cells(&header.map(|v| v as u32));
    blob.resize(structure, 0);
    blob.extend(dt.structure);
    blob.extend(dt.strings);
    blob
}

#[cfg(test)]
mod tests {
    #[test]
    fn blob_is_consistent() {
        let blob = super::j716s();
        let word =
            |i: usize| u32::from_be_bytes(blob[4 * i..4 * i + 4].try_into().unwrap()) as usize;
        assert_eq!(word(0), 0xd00d_feed);
        assert_eq!(word(1), blob.len());
        assert_eq!(word(2) + word(9), word(3));
        assert_eq!(word(3) + word(8), blob.len());
        // The structure block ends with FDT_END right before the strings.
        assert_eq!(word(word(3) / 4 - 1), 9);
    }
}
