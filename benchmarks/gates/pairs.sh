#!/bin/bash
# Alternating pairs of two builds of the packed-record benchmark (A B, B A,
# A B, ...) on all 18 streams, the protocol for a change to the decoder: each
# run's jobs are read against its own iced, and the two trees' times are
# compared per pair, so that a drift of the host's speed cancels.
#
# Usage: bash benchmarks/gates/pairs.sh A_BIN_DIR B_BIN_DIR OUT PAIRS [ROUNDS] [JOBS]
#   ROUNDS defaults to 5; JOBS, a comma list for VARCHA_BENCH_JOBS, to every
#   job. The gate pairs of a round use 10 pairs, 11 rounds and
#   iced,yaxpeax,inst-next; the standing uses 3 pairs, 5 rounds, every job.
# Environment: VARCHA_INPUTS, VARCHA_CORE and MAXLOAD as for measure.sh;
#   VARCHA_STREAMS limits the streams (VARCHA_BENCH_STREAMS).
# Output: OUT/a-K.txt and OUT/b-K.txt; `readings.py inst OUT` compares them.
set -u
A=$(cd "${1:?usage}" && pwd); B=$(cd "${2:?usage}" && pwd)
export OUT=${3:?usage}
N=${4:?usage}; ROUNDS=${5:-5}; JOBS=${6:-}
HERE=$(cd "$(dirname "$0")" && pwd)
IN=$(cd "${VARCHA_INPUTS:-$HERE/../../target}" && pwd) || exit 1
CORE=${VARCHA_CORE:-3}
ENVS=()
[ -n "$JOBS" ] && ENVS+=("VARCHA_BENCH_JOBS=$JOBS")
[ -n "${VARCHA_STREAMS:-}" ] && ENVS+=("VARCHA_BENCH_STREAMS=$VARCHA_STREAMS")
for k in $(seq 1 "$N"); do
    if [ $((k % 2)) -eq 1 ]; then order="a b"; else order="b a"; fi
    for s in $order; do
        if [ $s = a ]; then bin=$A; else bin=$B; fi
        bash "$HERE/run.sh" $s-$k "$CORE" -- env "${ENVS[@]}" "$bin/varcha-inst-bench" "$IN/inputs" "$ROUNDS" 300000 \
            "$IN/inputs-vector" "$IN/inputs-legacy" "$IN/inputs-x87" || exit 1
    done
done
echo "pairs done: $N"
