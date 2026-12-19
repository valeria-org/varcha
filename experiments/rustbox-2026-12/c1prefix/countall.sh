#!/bin/bash
# countall.sh CORE NAME... : inst-next (f64 mixed cpp evex), inst (f64 mixed cpp sse), stream (mixed sse address16 compiler32 floating32)
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
cd $C; CORE=$1; shift
for v in "$@"; do
  { python3 bcnt.py bin-$v $CORE floating64 mixed cpp evex | sed 's/inst-next/IN/'; JOBS=inst python3 bcnt.py bin-$v $CORE floating64 mixed cpp sse | sed 's/,inst,/,DI,/'; JOBS=stream python3 bcnt.py bin-$v $CORE mixed sse address16 compiler32 floating32 | sed 's/stream/ST/'; } > eva-$v.txt
  echo "$v $(awk -F, '{printf "%s/%s:%s ", $2, $1, $4}' eva-$v.txt)"
done
