#!/bin/bash
# shapecyc.sh BIN JOB CORE HEX... -> instructions and cycles per record of each repeated shape
BIN=$1; JOB=$2; CORE=$3; shift 3
for h in "$@"; do
  r() { SHAPES_COUNT=$JOB:$1 perf stat -x, -e cpu_core/instructions/u,cpu_core/cycles/u taskset -c $CORE $BIN 64 $h 2>&1 >/dev/null | grep -E 'instructions|cycles' | cut -d, -f1 | tr '\n' ' '; }
  a=($(for k in 1 2 3; do r 200; echo; done | sort -n | head -1)); b=($(for k in 1 2 3; do r 2200; echo; done | sort -n | head -1))
  python3 -c "print('$h', round((${b[0]}-${a[0]})/2000/1000,1), round((${b[1]}-${a[1]})/2000/1000,1))"
done
