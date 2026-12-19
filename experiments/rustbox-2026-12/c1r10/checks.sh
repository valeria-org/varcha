#!/bin/bash
# checks.sh TAG : packed check and lengths check (release, non-incremental, E-cores)
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10
cd /home/claude/projects/varcha-ws/varcha-c1 || exit 1
X=/home/claude/projects/varcha-ws/varcha/target/xed-inventory/inputs.tsv
CARGO_INCREMENTAL=0 taskset -c 8-19 cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin check -- $X 1000000 > $S/check-$1.log 2>&1; echo "check exit $?" >> $S/check-$1.log
CARGO_INCREMENTAL=0 taskset -c 8-19 cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin lengths -- $X 3000 > $S/lengths-$1.log 2>&1; echo "lengths exit $?" >> $S/lengths-$1.log
tail -3 $S/check-$1.log; tail -3 $S/lengths-$1.log
