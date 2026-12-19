#!/bin/bash
# Build every timed binary of one tree, non-incrementally, and copy them to
# BIN_DIR: the packed-record benchmark (C1, C2, C3, C6), its `check`, `lengths`
# and `shapes`, the C4 benchmark and its equality tools, the C5 benchmark and
# its oracle, libvarcha.so and the C batch benchmark `c_bench` (C6).
#
# Usage: bash benchmarks/gates/build.sh TREE BIN_DIR
#   TREE is a Varcha checkout; the benchmark workspaces need the iced and
#   fARM64 checkouts beside it (TREE/../iced, TREE/../fARM64).
# Environment: VARCHA_TOOLCHAIN (default 1.100.1), VARCHA_CPUS (taskset list
# for the build, to keep it off the timing cores).
# Every copied binary's .comment must name the toolchain, or the build fails:
# a tree outside a rustup directory override silently builds with the default.
set -eu
TREE=$(cd "${1:?usage: build.sh TREE BIN_DIR}" && pwd)
mkdir -p "${2:?usage: build.sh TREE BIN_DIR}"
BIN=$(cd "$2" && pwd)
TC=${VARCHA_TOOLCHAIN:-1.100.1}
export CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=$TC CARGO_TARGET_DIR=$TREE/target/bench-ni
if [ -n "${VARCHA_CPUS:-}" ]; then PIN="taskset -c $VARCHA_CPUS"; else PIN=""; fi
cd "$TREE"
for m in benchmarks/inst benchmarks/c4 benchmarks/arm/c5; do
    $PIN cargo build --release --offline --manifest-path $m/Cargo.toml --bins
done
$PIN cargo build --release --offline -p varcha-c
R=$CARGO_TARGET_DIR/release
for b in varcha-inst-bench check lengths shapes varcha-c4 format_equal encode_digest relocate_digest relocate_compare c5 oracle; do
    [ -f "$R/$b" ] && cp "$R/$b" "$BIN/"
done
cp "$R/libvarcha.so" "$BIN/"
$PIN clang -O2 -std=c17 -I bindings/c/include benchmarks/inst/c_bench.c -L "$BIN" -lvarcha -Wl,-rpath,"$BIN" -o "$BIN/c_bench"
{ git rev-parse HEAD; echo "dirty files: $(git status --porcelain | wc -l)"; echo "toolchain: $TC"; } > "$BIN/commit"
bad=0
for f in "$BIN"/*; do
    [ -x "$f" ] || [ "${f##*.}" = so ] || continue
    v=$(readelf -p .comment "$f" 2>/dev/null | grep -o 'rustc version [0-9.]*' | sort -u)
    [ -z "$v" ] && continue
    [ "$v" = "rustc version $TC" ] || { echo "$f: $v, not $TC" >&2; bad=1; }
done
[ $bad -eq 0 ] && echo "built $(head -c 12 "$BIN/commit") into $BIN with rustc $TC"
exit $bad
