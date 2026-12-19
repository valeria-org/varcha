#!/bin/bash
# checks.sh TAG : cargo test -p varcha-x86, packed check and lengths check (non-incremental, E-cores)
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
cd /home/claude/projects/varcha-ws/varcha-c1 || exit 1
X=/home/claude/projects/varcha-ws/varcha/target/xed-inventory/inputs.tsv
CARGO_INCREMENTAL=0 taskset -c 8-19 cargo test -p varcha-x86 > $C/test-$1.log 2>&1; echo "test exit $?" >> $C/test-$1.log
CARGO_INCREMENTAL=0 taskset -c 8-19 cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin check -- $X 1000000 > $C/check-$1.log 2>&1; echo "check exit $?" >> $C/check-$1.log
CARGO_INCREMENTAL=0 taskset -c 8-19 cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin lengths -- $X 3000 > $C/lengths-$1.log 2>&1; echo "lengths exit $?" >> $C/lengths-$1.log
grep -E '^test result' $C/test-$1.log | awk '{p+=$4; f+=$6} END {print "tests passed", p, "failed", f}'; tail -1 $C/test-$1.log
tail -2 $C/check-$1.log; tail -2 $C/lengths-$1.log
