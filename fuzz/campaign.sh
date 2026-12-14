#!/bin/bash
# Run the recorded campaign: every family, mode and generator for a fixed
# time budget with two worker threads. Usage (from the repository root, Git
# Bash on Windows):
#   fuzz/campaign.sh MINUTES_X86_64 MINUTES_OTHER [SEED]
# Pinned inputs default to the main checkout's target directory, also when
# run from a git worktree; override with X86_INPUTS (directory of NAME.bin +
# NAME.widths) and A64_INPUTS (comma-separated little-endian A64 word files).
# On Linux every run is pinned with taskset to the cores in CPUS (default
# 8-19, the efficiency cores of rustbox). Windows runs are not pinned.
set -e  # a run with unexplained findings exits 1; keep going
M64=${1:-10}
MOTHER=${2:-8}
SEED=${3:-20261214}
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) WINDOWS=1 ;;
    *) WINDOWS= ;;
esac
# The main checkout is the parent of git's common directory.
COMMON=$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || COMMON="$(pwd -W 2>/dev/null || pwd)/.git"
MAIN=${COMMON%/.git}
X86_INPUTS=${X86_INPUTS:-$MAIN/target/inputs}
A=${A64_DIR:-$MAIN/target/fp71/corpus}
A64_INPUTS=${A64_INPUTS:-$A/backend.bin,$A/isolated.bin,$A/mixed.bin,$A/simd.bin,$A/integer.bin}
OUT=target/fuzz/campaign
mkdir -p "$OUT" target/tmp
if [ -n "$WINDOWS" ]; then
    BIN=target/release/varcha-fuzz.exe
    PIN=()
    export TMP="$(pwd)/target/tmp" TEMP="$(pwd)/target/tmp"
else
    BIN=target/release/varcha-fuzz
    PIN=(taskset -c "${CPUS:-8-19}")
    export TMPDIR="$(pwd)/target/tmp"
fi
run() {
    "${PIN[@]}" "$BIN" run --threads 2 --seed "$SEED" --out "$OUT" --asm-batch 30000 --stream-every 8 "$@" > /dev/null || true
}
for gen in random structured corpus; do
    run --family x86 --mode 64 --gen $gen --time $((M64 * 60)) --corpus "$X86_INPUTS"
done
for mode in 32 16; do
    for gen in random structured corpus; do
        run --family x86 --mode $mode --gen $gen --time $((MOTHER * 60)) --corpus "$X86_INPUTS"
    done
done
for gen in random structured corpus; do
    run --family a64 --gen $gen --time $((MOTHER * 60)) --a64-corpus "$A64_INPUTS"
done
