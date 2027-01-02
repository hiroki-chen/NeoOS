#!/bin/sh
# Run from the root of the repository. Keep the old dependency graph
# outside both workspaces.
set -eu
out="$PWD/target/heap-bench"
mkdir -p "$out"
git show d7eb64b6321d2a562a7195d71e17adf91b0161fa:kernel/src/sync/irq_alloc.rs > "$out/base.rs"
cat > "$out/Cargo.toml" <<MANIFEST
[workspace]
[package]
name = "heap-bench"
version = "0.0.0"
edition = "2021"
[[bin]]
name = "heap-bench"
path = "$PWD/tools/net/heap_bench.rs"
[dependencies]
buddy_system_allocator = { version = "=0.8.0", features = ["const_fn"] }
spin = "0.9"
MANIFEST
cargo build --offline --manifest-path "$out/Cargo.toml" --release
timeout 60 "$out/target/release/heap-bench"
