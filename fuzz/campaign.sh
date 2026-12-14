#!/bin/bash
# Run the recorded campaign: every family, mode and generator for a fixed
# time budget with two worker threads. Usage (from the repository root):
#   fuzz/campaign.sh MINUTES_X86_64 MINUTES_OTHER [SEED]
# Pinned inputs default to the main checkout's target directory; override
# with X86_INPUTS (directory of NAME.bin + NAME.widths) and A64_INPUTS
# (comma-separated little-endian A64 word files).
set -e  # a run with unexplained findings exits 1; keep going
M64=${1:-10}
MOTHER=${2:-8}
SEED=${3:-20261214}
X86_INPUTS=${X86_INPUTS:-D:/binsnake/disassemblers/varcha/target/inputs}
A=${A64_DIR:-D:/binsnake/disassemblers/varcha/target/fp71/corpus}
A64_INPUTS=${A64_INPUTS:-$A/backend.bin,$A/isolated.bin,$A/mixed.bin,$A/simd.bin,$A/integer.bin}
BIN=target/release/varcha-fuzz.exe
OUT=target/fuzz/campaign
mkdir -p "$OUT"
export TMP="$(pwd)/target/tmp" TEMP="$(pwd)/target/tmp"
mkdir -p "$TMP"
run() {
    "$BIN" run --threads 2 --seed "$SEED" --out "$OUT" --asm-batch 30000 --stream-every 8 "$@" > /dev/null || true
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
