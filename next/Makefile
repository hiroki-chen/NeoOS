RUST_BIN := $(shell rustc --print sysroot)/lib/rustlib/$(shell rustc -vV | sed -n 's/^host: //p')/bin
TARGET := x86_64-unknown-none
USER_TARGET := x86_64-unknown-linux-musl
# Include the script checksum in Cargo's fingerprint so linker edits relink drivers.
DRIVER_FLAGS := -Crelocation-model=pic -Cno-redzone=yes -Clink-arg=-T$(CURDIR)/next.ld \
                -Clink-arg=-pie -Clink-arg=--no-dynamic-linker -Cmetadata=next$(shell cksum next.ld | cut -d' ' -f1)
BUILD_DRIVER = RUSTFLAGS="$(DRIVER_FLAGS)" cargo build --release --target $(TARGET) --target-dir $(CURDIR)/target
# No symbol table is needed for R_X86_64_RELATIVE records.
PACK := $(RUST_BIN)/rust-objcopy --allow-broken-links -O binary -j .next -j .rela.dyn

.PHONY: all driver check
all: build/nextctl build/echo.next build/boot_time.next

build:
	mkdir -p $@

build/nextctl: src/nextctl.rs Cargo.toml Makefile | build
	cargo build --release --features cli --target $(USER_TARGET) --target-dir target --bin nextctl
	cp target/$(USER_TARGET)/release/nextctl $@

build/%.next: examples/%.rs src/lib.rs src/abi.rs Cargo.toml next.ld Makefile | build
	$(BUILD_DRIVER) --features examples --example $*
	$(PACK) target/$(TARGET)/release/examples/$* $@

# Build an independent Cargo binary crate using this SDK as a path dependency.
driver: | build
	@test -n "$(MANIFEST)" -a -n "$(BIN)" || { echo 'Set MANIFEST=/path/to/Cargo.toml BIN=driver_name'; exit 2; }
	$(BUILD_DRIVER) --manifest-path "$(MANIFEST)" --bin "$(BIN)"
	$(PACK) "target/$(TARGET)/release/$(BIN)" "build/$(BIN).next"

check: all build/reject.next
	cargo test --lib
	cd .. && cargo kbuild --release --work-dir next/build
	python3 -B check.py
