#!/bin/bash
# countf.sh CORE NAME... : facade-oriented counts
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
cd $C; CORE=$1; shift
for v in "$@"; do
  { python3 bcnt.py bin-$v $CORE floating64 mixed cpp evex avx; JOBS=stream python3 bcnt.py bin-$v $CORE sse mixed address16 address32 compiler32 floating32; } > evf-$v.txt
  echo "$v $(awk -F, '{printf "%s/%s:%s ", $1, substr($2,1,2), $4}' evf-$v.txt)"
done
