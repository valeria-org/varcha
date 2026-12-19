#!/bin/bash
# bld.sh LABEL : non-incremental release build of the packed-record benchmark from the
# varcha-c1 worktree on the E-cores; copies the binaries to c1prefix/bin-LABEL.
set -eu
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
cd /home/claude/projects/varcha-ws/varcha-c1
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/bench-ni taskset -c 8-19 cargo build --release --offline --manifest-path benchmarks/inst/Cargo.toml 2>&1 | tail -3
mkdir -p $C/bin-$1
for b in varcha-inst-bench shapes; do cp target/bench-ni/release/$b $C/bin-$1/$b; done
readelf -p .comment $C/bin-$1/varcha-inst-bench | grep -o 'rustc version [0-9.]*' | sort -u
git rev-parse --short HEAD > $C/bin-$1/commit; git diff --stat | tail -1 >> $C/bin-$1/commit
