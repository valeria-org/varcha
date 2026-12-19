#!/bin/bash
# Timed runs of one tree's binaries for the speed gates, through run.sh.
#
# Usage: bash benchmarks/gates/measure.sh BIN_DIR OUT PHASE...
#   BIN_DIR from build.sh; OUT the output folder; phases, in any order:
#   standing  every job of the packed-record benchmark, 5 rounds (C1, C2, C3)
#   gate      iced, yaxpeax and inst-next, 11 rounds (the C1 gate runs)
#   c4        the C4 benchmark: formatting, encoding, relocation and info rows
#             against iced in the same run, 5 rounds
#   c5        the C5 benchmark against fARM64 and LLVM-C (and Capstone with
#             VARCHA_CAPSTONE), 7 rounds
#   c6        rotations of the Rust packed loop (`inst`) and the C batch
#             (`c_bench`) on every stream, 7 rounds
# Environment:
#   VARCHA_INPUTS  folder holding inputs, inputs-vector, inputs-legacy,
#                  inputs-x87 and a64-oracle/a64, restored from bench-data
#                  (default: target of the checkout holding this script)
#   VARCHA_CORE    timing core (default 3: a performance core, idle otherwise)
#   VARCHA_RUNS    runs per phase (default: standing 3, gate 10, c4 3, c5 3, c6 3)
#   VARCHA_CAPSTONE  path to libcapstone.so (6.0.0-Alpha11) for the C5 Capstone jobs
#   MAXLOAD        run.sh waits for a one-minute load below it (default 4)
# readings.py turns OUT into the gate readings.
set -u
BIN=$(cd "${1:?usage: measure.sh BIN_DIR OUT PHASE...}" && pwd)
export OUT=${2:?usage: measure.sh BIN_DIR OUT PHASE...}
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
IN=$(cd "${VARCHA_INPUTS:-$HERE/../../target}" && pwd) || exit 1
CORE=${VARCHA_CORE:-3}
R="bash $HERE/run.sh"
X86="$IN/inputs"
MORE="$IN/inputs-vector $IN/inputs-legacy $IN/inputs-x87"
for phase in "$@"; do
    case $phase in
    standing)
        for r in $(seq 1 "${VARCHA_RUNS:-3}"); do
            $R inst-$r "$CORE" -- "$BIN/varcha-inst-bench" "$X86" 5 300000 $MORE || exit 1
        done ;;
    gate)
        for r in $(seq 1 "${VARCHA_RUNS:-10}"); do
            $R gate-$r "$CORE" -- env VARCHA_BENCH_JOBS=iced,yaxpeax,inst-next "$BIN/varcha-inst-bench" "$X86" 11 300000 $MORE || exit 1
        done ;;
    c4)
        for r in $(seq 1 "${VARCHA_RUNS:-3}"); do
            $R c4-$r "$CORE" -- "$BIN/varcha-c4" "$X86" 5 200000 || exit 1
        done ;;
    c5)
        J=compact,record,print,record+print,farm,farm+print,llvm
        CS=()
        if [ -n "${VARCHA_CAPSTONE:-}" ]; then J=$J,capstone,capstone+detail; CS=(--capstone "$VARCHA_CAPSTONE"); fi
        for r in $(seq 1 "${VARCHA_RUNS:-3}"); do
            $R c5-$r "$CORE" -- env VARCHA_C5_JOBS=$J "$BIN/c5" "$IN/a64-oracle/a64" 7 300000 "${CS[@]}" || exit 1
        done ;;
    c6)
        for r in $(seq 1 "${VARCHA_RUNS:-3}"); do
            $R c6inst-$r "$CORE" -- env VARCHA_BENCH_JOBS=inst "$BIN/varcha-inst-bench" "$X86" 5 300000 $MORE || exit 1
            for f in "$X86"/{mixed,backend,cpp,holdout}.bin "$IN"/inputs-vector/{sse,avx,evex}.bin "$IN"/inputs-x87/floating64.bin \
                     "$IN"/inputs-legacy/{address,arithmetic,branch,compiler}{16,32}.bin "$IN"/inputs-x87/floating{16,32}.bin; do
                s=$(basename "$f" .bin)
                case $s in *16) m=16 ;; *32) m=32 ;; *) m=64 ;; esac
                $R cbench-$s-$r "$CORE" -- "$BIN/c_bench" "$f" 7 300000 $m || exit 1
            done
        done ;;
    *) echo "unknown phase $phase" >&2; exit 1 ;;
    esac
done
echo "measured: $*"
