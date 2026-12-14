#!/bin/bash
# Run the recorded x86 campaign with the XED oracle: every x86 mode and
# generator for a fixed time budget with two worker threads, pinned to
# cores 0 and 2 at normal priority (Windows `start /affinity 0x05`).
# Usage (from the repository root, Git Bash):
#   fuzz/campaign-xed.sh MINUTES_X86_64 MINUTES_OTHER [SEED] [XED_DLL]
# Pinned inputs default to the main checkout's target directory; override
# with X86_INPUTS (directory of NAME.bin + NAME.widths). AFFINITY selects
# another core mask. Summaries go to target/fuzz/campaign-xed.
set -e
M64=${1:-10}
MOTHER=${2:-8}
SEED=${3:-20261216}
XED=${4:+--xed-dll $4}
X86_INPUTS=${X86_INPUTS:-D:/binsnake/disassemblers/varcha/target/inputs}
AFFINITY=${AFFINITY:-0x05}
BIN='target\release\varcha-fuzz.exe'
OUT=target/fuzz/campaign-xed
mkdir -p "$OUT"
export TMP="$(pwd -W)/target/tmp" TEMP="$(pwd -W)/target/tmp"
mkdir -p target/tmp
run() {
    # A run with unexplained findings exits 1; keep going.
    # No window title argument: `start` would read a quoted one as the title.
    MSYS_NO_PATHCONV=1 cmd /c "start /affinity $AFFINITY /wait /b $BIN run --threads 2 --seed $SEED --out $OUT --asm-batch 30000 --stream-every 8 $XED $*" > /dev/null 2>&1 || true
}
for gen in random structured corpus; do
    run --family x86 --mode 64 --gen $gen --time $((M64 * 60)) --corpus "$X86_INPUTS"
done
for mode in 32 16; do
    for gen in random structured corpus; do
        run --family x86 --mode $mode --gen $gen --time $((MOTHER * 60)) --corpus "$X86_INPUTS"
    done
done
