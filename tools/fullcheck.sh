#!/bin/bash
# Full verification of a Varcha checkout: tools/verify.py, the C and C++
# clients, the ABI and Python checks, the A64 equality oracle, the x86 packed
# record and length checks, the fuzz reproducers and the Windows cross-check.
# tools/VERIFY.md describes each step and what a pass looks like.
#
# Usage: bash tools/fullcheck.sh LABEL
#
# Environment (all optional):
#   VARCHA_ROOT     checkout to verify (default: the checkout holding this script)
#   VARCHA_DATA     folder with the restored bench-data: a64-oracle/a64 and
#                   xed-inventory/inputs.tsv (default: $VARCHA_ROOT/target)
#   VARCHA_LOGS     log folder (default: $VARCHA_ROOT/target/fullcheck/LABEL)
#   VARCHA_CPUS     CPU list for taskset, for example 8-19, to keep builds off
#                   the cores used for timing (default: no pinning)
#   VARCHA_WINDOWS_TOOLCHAINS
#                   toolchains for the Windows cross-check, each with the
#                   x86_64-pc-windows-msvc and -gnu standard libraries
#                   (default: "1.100.1 1.99.0 1.97.1"; empty skips the cross-check)
#   VARCHA_TOOLCHAIN
#                   the toolchain that must build the checkout (default 1.100.1)
#   VARCHA_ORACLE_SHA
#                   expected SHA-256 of the A64 oracle output (default: by tree)
#
# Exit status 0 only if every step returns 0 and the oracle digest, the packed
# and length checks and the fuzz reproducers read as a pass.
set -u
LABEL=${1:?usage: fullcheck.sh LABEL}
ROOT=${VARCHA_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
cd "$ROOT" || exit 1
ROOT=$(pwd)
DATA=$(cd "${VARCHA_DATA:-$ROOT/target}" && pwd) || exit 1
L=${VARCHA_LOGS:-$ROOT/target/fullcheck/$LABEL}
WIN=${VARCHA_WINDOWS_TOOLCHAINS-1.100.1 1.99.0 1.97.1}
TC=${VARCHA_TOOLCHAIN:-1.100.1}
mkdir -p "$L" && L=$(cd "$L" && pwd)
: > "$L/summary.txt"
# Release builds must not be incremental: an incremental build changes the
# generated code, and some hosts enable it in the user's Cargo configuration.
export CARGO_INCREMENTAL=0
export RUSTUP_TOOLCHAIN=$TC
if [ -n "${VARCHA_CPUS:-}" ]; then PIN="taskset -c $VARCHA_CPUS"; else PIN=""; fi
fail=0
run() {
    local name=$1; shift
    local s=$(date +%s)
    "$@" > "$L/$name.log" 2>&1
    local rc=$?
    echo "$name rc=$rc $(( $(date +%s) - s ))s" >> "$L/summary.txt"
    [ $rc -eq 0 ] || fail=1
    return $rc
}
note() { echo "$*" >> "$L/summary.txt"; }

note "commit $(git rev-parse --short HEAD) $(git status --porcelain | wc -l) dirty"
note "rustc $(rustc --version)"
case "$(rustc --version)" in
    "rustc $TC "*) ;;
    *) note "FAIL: rustc is not $TC"; fail=1 ;;
esac

run verify $PIN python3 -I -B tools/verify.py --target aarch64-unknown-none --target x86_64-unknown-none
run cbuild $PIN cargo build --release -p varcha-c
run c-client sh -c 'clang -std=c11 -O2 -Wall -Wextra -Werror -Ibindings/c/include consumers/examples/client.c -Ltarget/release -lvarcha -Wl,-rpath,$PWD/target/release -o target/c_client && target/c_client consumers/examples/parity.psv consumers/examples/profile-bits.csv'
run cpp-client sh -c 'clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Ibindings/c/include -Ibindings/cpp/include consumers/examples/client.cpp target/release/libvarcha.a -lpthread -ldl -lm -o target/cpp_client && clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Ibindings/c/include -Ibindings/cpp/include bindings/cpp/tests/python_adaptive.cpp target/release/libvarcha.a -lpthread -ldl -lm -o target/cpp_python_adaptive && clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Ibindings/c/include -Ibindings/cpp/include bindings/cpp/tests/wasm_threads.cpp target/release/libvarcha.a -lpthread -ldl -lm -o target/cpp_wasm_threads && target/cpp_python_adaptive && target/cpp_wasm_threads && target/cpp_client consumers/examples/parity.psv consumers/examples/profile-bits.csv'
run native-abi env VARCHA_LIBRARY="$ROOT/target/release/libvarcha.so" PYTHONPATH=bindings/python python3 -B tools/check_native_abi.py bindings/c/include/varcha.h --clang clang
run python sh -c 'cd bindings/python && VARCHA_LIBRARY="$0/target/release/libvarcha.so" python3 -B -m unittest discover -s tests' "$ROOT"

# The A64 equality oracle. The E1 rename (Profile::extensions_hi to
# extensions_1) changed the oracle's text: trees before it give 3630bebc,
# trees after it 81e58656. A recorded baseline, if present, is compared too.
if grep -q "extensions_hi" crates/core/src/lib.rs; then
    SHA=${VARCHA_ORACLE_SHA:-3630bebc501d34e581c7dd4029dd972e0f5a900445dc0a38fe6bc0788eedb82b}; BASE=base-3630bebc.bin
else
    SHA=${VARCHA_ORACLE_SHA:-81e58656ba14ead87603d8bfe7210c4a374f3e689f947c4b397b3a8ebbb62497}; BASE=base.bin
fi
AGAINST=()
[ -f "$DATA/a64-oracle/$BASE" ] && AGAINST=(--against "$DATA/a64-oracle/$BASE")
note "oracle expected $SHA${AGAINST:+, against $BASE}"
run oracle-build sh -c 'cd benchmarks/arm/c5 && CARGO_TARGET_DIR=../../../target $0 cargo build --release --offline --bin oracle' "$PIN"
mkdir -p target/a64-oracle
run oracle $PIN target/release/oracle "$DATA/a64-oracle/a64" "$DATA/a64-oracle/a64/inventory.txt" target/a64-oracle/new.bin "${AGAINST[@]}" --threads 8
grep -q "SHA-256 $SHA" "$L/oracle.log" || { note "FAIL: oracle digest is not $SHA"; fail=1; }
[ ${#AGAINST[@]} -eq 0 ] || grep -q "^0 differences" "$L/oracle.log" || { note "FAIL: oracle differs from $BASE"; fail=1; }

# Every x86 packed record against the full decoder, and the length scan.
run packed $PIN cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin check -- "$DATA/xed-inventory/inputs.tsv" 1000000
grep -q "mismatches 0$" "$L/packed.log" || { note "FAIL: packed records differ"; fail=1; }
run lengths $PIN cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin lengths -- "$DATA/xed-inventory/inputs.tsv" 3000
grep -q "mismatches 0$" "$L/lengths.log" || { note "FAIL: lengths differ"; fail=1; }

run fuzz-build sh -c 'cd fuzz && CARGO_TARGET_DIR=../target $0 cargo build --release --frozen' "$PIN"
run fuzz-replay $PIN target/release/varcha-fuzz replay
grep -q " 0 still fail" "$L/fuzz-replay.log" || { note "FAIL: fuzz reproducers fail"; fail=1; }

# Windows stays supported: clippy with warnings denied for both Windows
# targets, every workspace package including the C binding.
if [ -n "$WIN" ]; then
    VARCHA_CPUS=${VARCHA_CPUS:-} bash tools/windows-check.sh "$L" $WIN || fail=1
fi

{
    echo "---"
    grep -E "Linked|test result" "$L/verify.log" | awk '/test result/{p+=$4;f+=$6} /Linked/{print} END{print "verify tests passed",p,"failed",f}'
    tail -n 3 "$L/c-client.log" "$L/cpp-client.log" | grep -E "passed|Checked"
    tail -n 1 "$L/native-abi.log"
    grep -E "^Ran|^OK|FAILED" "$L/python.log"
    grep -E "total:|differences" "$L/oracle.log"
    grep -E "^ok " "$L/packed.log"
    grep -E "^lengths " "$L/lengths.log"
    tail -n 1 "$L/fuzz-replay.log"
    if [ -n "$WIN" ]; then grep -E "^win-" "$L/summary.txt" | awk '{print $2}' | sort | uniq -c | sed "s/^/windows cross-check /"; fi
    [ $fail -eq 0 ] && echo PASS || echo FAIL
} >> "$L/summary.txt"
cat "$L/summary.txt"
exit $fail
