#!/bin/bash
cd /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c5p
S=backend,isolated,mixed,simd,sve,sme,inv-base,inv-simd,inv-sve,inv-sme
for b in base text digits inst layout svew2 group fp2 svecommit extcommit brefcommit veccommit regcommit regwcommit; do
  for j in print record+print; do
    if [ $b = base ] || [ $b = text ] || [ $b = digits ]; then [ $j = record+print ] && continue; fi
    CORE=7 ./icount.sh ./c5-$b $S $j | sed "s/^/$b,/"
  done
done
CORE=7 ./icount.sh ./c5-regwcommit $S farm+print | sed "s/^/farm,/"
