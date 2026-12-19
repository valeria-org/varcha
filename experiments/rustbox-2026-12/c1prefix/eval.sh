#!/bin/bash
# eval.sh LABEL : build bin-LABEL, then cycles per record of inst-next (floating64 mixed cpp evex)
# and the facade stream (mixed cpp compiler32 branch16 floating32) -> eval-LABEL.txt and one line
set -u
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
cd $C
./bld.sh $1 > /dev/null 2>&1 || { echo build failed; exit 1; }
{ python3 bcnt.py bin-$1 7 floating64 mixed cpp evex; JOBS=stream python3 bcnt.py bin-$1 7 mixed cpp compiler32 branch16 floating32; } > eval-$1.txt
echo "$1 $(awk -F, '{printf "%s/%s:%s ", $1, substr($2,1,2), $4}' eval-$1.txt)"
