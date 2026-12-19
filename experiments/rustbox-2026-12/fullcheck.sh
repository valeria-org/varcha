#!/bin/bash
# Full verification of the varcha main checkout on rustbox (section 1 checks).
# Usage: [ROOT=/path/to/worktree] fullcheck.sh LABEL   -> logs in scratchpad/logs/full-LABEL/
# ROOT defaults to the main checkout. Reference data (A64 oracle streams and
# baseline, XED inventory inputs) is read from the main checkout's target/.
set -u
ROOT=${ROOT:-/home/claude/projects/varcha-ws/varcha}
DATA=/home/claude/projects/varcha-ws/varcha/target
cd "$ROOT" || exit 1
L=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/logs/full-$1
mkdir -p "$L"; : > "$L/summary.txt"
export CARGO_INCREMENTAL=0
T="taskset -c 8-19"
run() { name=$1; shift; s=$(date +%s); "$@" > "$L/$name.log" 2>&1; rc=$?; echo "$name rc=$rc $(( $(date +%s)-s ))s" >> "$L/summary.txt"; return $rc; }
echo "commit $(git rev-parse --short HEAD) $(git status --porcelain | wc -l) dirty" >> "$L/summary.txt"
run verify $T python3 -I -B tools/verify.py --target aarch64-unknown-none --target x86_64-unknown-none
run cbuild $T cargo build --release -p varcha-c
run c-client sh -c 'clang -std=c11 -O2 -Wall -Wextra -Werror -Ibindings/c/include consumers/examples/client.c -Ltarget/release -lvarcha -Wl,-rpath,$PWD/target/release -o target/c_client && target/c_client consumers/examples/parity.psv consumers/examples/profile-bits.csv'
run cpp-client sh -c 'clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Ibindings/c/include -Ibindings/cpp/include consumers/examples/client.cpp target/release/libvarcha.a -lpthread -ldl -lm -o target/cpp_client && target/cpp_client consumers/examples/parity.psv consumers/examples/profile-bits.csv'
run native-abi env VARCHA_LIBRARY=$PWD/target/release/libvarcha.so PYTHONPATH=bindings/python python3 -B tools/check_native_abi.py bindings/c/include/varcha.h --clang clang
run python sh -c 'cd bindings/python && VARCHA_LIBRARY=$OLDPWD/target/release/libvarcha.so python3 -B -m unittest discover -s tests'
run oracle-build sh -c 'cd benchmarks/arm/c5 && CARGO_TARGET_DIR=../../../target taskset -c 8-19 cargo build --release --offline --bin oracle'
# The E1 rename (extensions_hi -> extensions_1) changed the oracle's Debug text:
# trees before it compare with the 3630bebc baseline, trees after it with 81e58656.
if grep -q "extensions_hi" crates/core/src/lib.rs; then BASE=base-3630bebc.bin; else BASE=base.bin; fi
echo "oracle baseline $BASE" >> "$L/summary.txt"
run oracle $T sh -c 'mkdir -p target/a64-oracle && target/release/oracle $0/a64-oracle/a64 $0/a64-oracle/a64/inventory.txt target/a64-oracle/new.bin --against $0/a64-oracle/$1 --threads 8' "$DATA" "$BASE"
run packed $T cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin check -- "$DATA/xed-inventory/inputs.tsv" 1000000
run fuzz-build sh -c 'cd fuzz && CARGO_TARGET_DIR=../target taskset -c 8-19 cargo build --release --frozen'
run fuzz-replay $T target/release/varcha-fuzz replay
# Windows cross-check (E3 deferred; Windows support stays a goal). The pinned 1.100.1
# has no Windows std; 1.99.0 and the minimum supported 1.97.1 have both targets.
for tc in 1.99.0 1.97.1; do for tg in x86_64-pc-windows-msvc x86_64-pc-windows-gnu; do
  run win-$tc-$tg-all $T env CARGO_TARGET_DIR=target/win-$tc cargo +$tc clippy --offline --workspace --all-features --all-targets --target $tg -- -D warnings
  run win-$tc-$tg-nodef $T env CARGO_TARGET_DIR=target/win-$tc cargo +$tc clippy --offline --workspace --no-default-features --all-targets --target $tg -- -D warnings
done; done
{
  echo "---"
  grep -E "Linked|test result" "$L/verify.log" | awk '/test result/{p+=$4;f+=$6} /Linked/{print} END{print "verify tests passed",p,"failed",f}'
  tail -n 3 "$L/c-client.log" "$L/cpp-client.log" | grep -E "passed|Checked"
  tail -n 1 "$L/native-abi.log"
  grep -E "^Ran|^OK|FAILED" "$L/python.log"
  grep -E "total:|differences" "$L/oracle.log"
  grep -E "^ok " "$L/packed.log"
  tail -n 1 "$L/fuzz-replay.log"
  grep -E "^win-" "$L/summary.txt" | awk '{print $2}' | sort | uniq -c | sed "s/^/windows cross-check /"
} >> "$L/summary.txt"
echo ALLDONE >> "$L/summary.txt"
