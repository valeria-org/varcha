#!/bin/bash
# Run the recorded x86 campaign with the XED oracle: every x86 mode and
# generator for a fixed time budget with two worker threads, pinned at
# normal priority. Windows pins to cores 0 and 2 with
# `start /affinity 0x05`; AFFINITY selects another core mask. Linux pins
# with taskset to the cores in CPUS (default 8-19, the efficiency cores of
# rustbox).
# Usage (from the repository root, Git Bash on Windows):
#   fuzz/campaign-xed.sh MINUTES_X86_64 MINUTES_OTHER [SEED] [XED_LIBRARY]
# Pinned inputs default to the main checkout's target directory, also when
# run from a git worktree; override with X86_INPUTS (directory of NAME.bin +
# NAME.widths). Summaries go to target/fuzz/campaign-xed.
set -e
M64=${1:-10}
MOTHER=${2:-8}
SEED=${3:-20261216}
XED=${4:+--xed-dll $4}
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) WINDOWS=1 ;;
    *) WINDOWS= ;;
esac
# The main checkout is the parent of git's common directory.
COMMON=$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || COMMON="$(pwd -W 2>/dev/null || pwd)/.git"
MAIN=${COMMON%/.git}
X86_INPUTS=${X86_INPUTS:-$MAIN/target/inputs}
OUT=target/fuzz/campaign-xed
mkdir -p "$OUT" target/tmp
if [ -n "$WINDOWS" ]; then
    AFFINITY=${AFFINITY:-0x05}
    BIN='target\release\varcha-fuzz.exe'
    export TMP="$(pwd -W)/target/tmp" TEMP="$(pwd -W)/target/tmp"
    run() {
        # A run with unexplained findings exits 1; keep going.
        # No window title argument: `start` would read a quoted one as the title.
        MSYS_NO_PATHCONV=1 cmd /c "start /affinity $AFFINITY /wait /b $BIN run --threads 2 --seed $SEED --out $OUT --asm-batch 30000 --stream-every 8 $XED $*" > /dev/null 2>&1 || true
    }
else
    CPUS=${CPUS:-8-19}
    BIN=target/release/varcha-fuzz
    export TMPDIR="$(pwd)/target/tmp"
    run() {
        # A run with unexplained findings exits 1; keep going.
        taskset -c "$CPUS" "$BIN" run --threads 2 --seed "$SEED" --out "$OUT" --asm-batch 30000 --stream-every 8 $XED "$@" > /dev/null 2>&1 || true
    }
fi
for gen in random structured corpus; do
    run --family x86 --mode 64 --gen $gen --time $((M64 * 60)) --corpus "$X86_INPUTS"
done
for mode in 32 16; do
    for gen in random structured corpus; do
        run --family x86 --mode $mode --gen $gen --time $((MOTHER * 60)) --corpus "$X86_INPUTS"
    done
done
