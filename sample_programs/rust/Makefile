include ../common.mk

CARGO_DEBUG	?= 1

ifeq ($(CARGO_DEBUG), 1)
	CARGO_OUTPUT = $(CURDIR)/target/x86_64-unknown-none/debug
else
	CARGO_COMMAND += --release
	CARGO_OUTPUT = $(CURDIR)/target/x86_64-unknown-none/release
endif

.phony: hello all clean

hello:
	cargo build $(CARGO_COMMAND) --bin hello_rust
	@cp "$(CARGO_OUTPUT)/hello_rust" $(OUTPUT_PATH)

clean:
	@cargo clean
