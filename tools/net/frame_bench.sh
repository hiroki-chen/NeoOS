#!/bin/sh
# Compile the kernel's old bitmap and frame stacks in the same binary.
set -eu
out="$PWD/target/frame-bench"
mkdir -p "$out"
base=d7eb64b6321d2a562a7195d71e17adf91b0161fa
git show "$base:kernel/src/memory/frames.rs" > "$out/frames.rs"
{
    echo 'use crate::error::*; use std::ops::Range; use bit_field::BitField;'
    echo "#[path = \"$out/frames.rs\"] pub mod frames;"
    git show "$base:kernel/src/memory.rs" | sed -n '/^fn find_contiguous(/,/^pub type Chunk256MiB =/p'
} > "$out/base.rs"
cat > "$out/Cargo.toml" <<MANIFEST
[workspace]
[package]
name = "frame-bench"
version = "0.0.0"
edition = "2021"
[[bin]]
name = "frame-bench"
path = "$PWD/tools/net/frame_bench.rs"
[dependencies]
bit_field = "0.10.1"
MANIFEST
cargo build --offline --manifest-path "$out/Cargo.toml" --release
timeout 60 "$out/target/release/frame-bench"
