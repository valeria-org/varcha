#!/bin/bash
# countg.sh CORE NAME... : mode-generic loops (inst, stream) on long-mode streams + inst-next on floating64/mixed
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
cd $C; CORE=$1; shift
for v in "$@"; do
  { python3 bcnt.py bin-$v $CORE floating64 mixed cpp; JOBS=inst python3 bcnt.py bin-$v $CORE floating64 mixed cpp sse; JOBS=stream python3 bcnt.py bin-$v $CORE mixed sse address16; } > evg-$v.txt
  echo "$v $(awk -F, '{printf "%s/%s:%s ", $1, substr($2,1,3), $4}' evg-$v.txt)"
done
