#!/bin/bash
# Build every timed or checked binary at current main and at the reference tree.
set -u
W=/home/claude/projects/varcha-ws/varcha-zydis
G=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates
export CARGO_INCREMENTAL=0
B="taskset -c 8-19 cargo build --release --offline"
cd $W
export CARGO_TARGET_DIR=$W/target/bench-ni
$B --manifest-path benchmarks/c4/Cargo.toml --bins || exit 1
$B --manifest-path benchmarks/arm/c5/Cargo.toml --bins || exit 1
$B --manifest-path benchmarks/inst/Cargo.toml --bins || exit 1
$B -p varcha-c || exit 1
mkdir -p $G/bin-main
cp $CARGO_TARGET_DIR/release/{varcha-c4,format_equal,encode_digest,relocate_digest,relocate_compare,c5,oracle,varcha-inst-bench} $G/bin-main/
cp $CARGO_TARGET_DIR/release/libvarcha.so $G/bin-main/
taskset -c 8-19 clang -O2 -std=c17 -I bindings/c/include benchmarks/inst/c_bench.c -L $G/bin-main -lvarcha -Wl,-rpath,$G/bin-main -o $G/bin-main/c_bench || exit 1
echo main-built
R=$W/target/ref-5905e5a
export CARGO_TARGET_DIR=$R/target/bench-ni
cd $R && $B --manifest-path benchmarks/c4/Cargo.toml --bins || exit 1
mkdir -p $G/bin-ref
cp $CARGO_TARGET_DIR/release/{varcha-c4,format_equal,encode_digest,relocate_digest,relocate_compare} $G/bin-ref/
echo ref-built
