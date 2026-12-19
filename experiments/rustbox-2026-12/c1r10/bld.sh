#!/bin/bash
# bld.sh NAME : build bench and shapes non-incrementally on E-cores, copy to bin/bench-NAME, bin/shapes-NAME, print loop address
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10
cd /home/claude/projects/varcha-ws/varcha-c1 || exit 1
CARGO_INCREMENTAL=0 taskset -c 8-19 cargo build --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin varcha-inst-bench --bin shapes > $S/build.log 2>&1 || { grep -E '^(error|warning)' -A8 $S/build.log | head -40; exit 1; }
grep -E '^warning' -A5 $S/build.log | head -20
cp benchmarks/inst/target/release/shapes $S/bin/shapes-$1 && cp benchmarks/inst/target/release/varcha-inst-bench $S/bin/bench-$1
a=$(objdump -d --no-show-raw-insn -C $S/bin/shapes-$1 | grep '^[0-9a-f]* <shapes::inst_next::long>:' | cut -d' ' -f1)
objdump -d --no-show-raw-insn -C $S/bin/shapes-$1 --start-address=0x$a --stop-address=$(printf "0x%x" $((0x$a + 0x4000))) > $S/$1-long.s
top=$(grep -E -A1 'cmp +%r[0-9a-z]+,%r1[0-5]$' $S/$1-long.s | grep -B1 -E 'jae' | head -1 | awk '{print $1}' | tr -d :)
echo "loop cmp at 0x$top"
