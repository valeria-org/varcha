#!/bin/bash
cd /home/claude/projects/varcha-ws/varcha-a3
PY="taskset -c 8-19 /home/claude/projects/varcha-ws/varcha-a3/target/venv-frozen/bin/python -I -B"
Z=/home/claude/projects/refs/xed/xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip
REP=/home/claude/projects/varcha-ws/varcha-a3/target/xed-inventory
run() { n=$1; shift; s=$(date +%s); "$@" > /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/c-$n.log 2>&1; echo "$n rc=$? $(( $(date +%s)-s ))s" >> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/consumers-summary.txt; }
: > /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/consumers-summary.txt
run vector-cpuid $PY tools/check_vector_cpuid.py $Z $REP
run vector-witnesses $PY tools/check_vector_witnesses.py $REP/witnesses.tsv
run scalar-cpuid $PY tools/check_scalar_cpuid.py $Z $REP
run rex2-cpuid $PY tools/check_rex2_cpuid.py $Z $REP /home/claude/projects/varcha-ws/varcha-a3/target/xed_inventory
run xed $PY tools/check_xed.py $Z
run apx-census $PY tools/check_apx_census.py $Z
run xed-more $PY tools/check_xed_more.py $Z
run redundant $PY tools/check_redundant_selectors.py /home/claude/projects/varcha-ws/varcha-a3/target/xed_inventory
echo ALLDONE >> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/consumers-summary.txt
