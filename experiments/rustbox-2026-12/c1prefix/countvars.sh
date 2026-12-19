#!/bin/bash
# countvars.sh CORE NAME... : eval counts for already-built variants on CORE
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
cd $C; CORE=$1; shift
for v in "$@"; do
  { python3 bcnt.py bin-$v $CORE floating64 mixed cpp evex; JOBS=stream python3 bcnt.py bin-$v $CORE mixed cpp compiler32 branch16 floating32; } > eval-$v.txt
  echo "$v $(awk -F, '{printf "%s/%s:%s ", $1, substr($2,1,2), $4}' eval-$v.txt)"
done
