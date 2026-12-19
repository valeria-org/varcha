#!/bin/bash
# probe-at.sh FEATURES COMMIT... : .text and read-only sizes of the footprint probe at each commit.
export CARGO_INCREMENTAL=0
f=$1; shift
for c in "$@"; do
  d=/home/claude/projects/varcha-ws/varcha-a3/target/fp-probe/$c
  rm -rf $d; mkdir -p $d && git -C /home/claude/projects/varcha-ws/varcha-a3 archive $c | tar -x -C $d || exit 1
  (cd $d/benchmarks/footprint && CARGO_TARGET_DIR=$d/target/p taskset -c 8-19 cargo build --release --offline --bin probe --no-default-features --features $f >/dev/null 2>&1) || { echo "$c build failed"; continue; }
  /usr/lib/llvm-21/bin/llvm-size -A $d/target/p/release/probe | awk -v c=$c -v f=$f '$1==".text"{t=$2} $1==".rodata"||$1==".data.rel.ro"{r+=$2} END{print c, f, "text", t, "ro", r}'
  rm -rf $d
done
