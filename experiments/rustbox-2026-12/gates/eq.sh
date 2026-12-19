#!/bin/bash
# C4 equality checks for one build: eq.sh LABEL BINDIR [BASELABEL]
set -u
G=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates
V=/home/claude/projects/varcha-ws/varcha
IN=$V/target/inputs
XED=$V/target/xed-inventory/inputs.tsv
L=$1; B=$2; BASE=${3:-}
D=$G/eq/$L; mkdir -p $D
T="taskset -c 8-19"
VARCHA_ENCODE_INST=1 $T $B/encode_digest $IN $XED $D/lines.txt > $D/enc.log 2>&1; echo "encode_digest rc=$?"
grep differ= $D/enc.log | grep -vc 'differ=0' | sed 's/^/sections with packed differences: /'
grep -c 'differ=0' $D/enc.log | sed 's/^/sections with differ=0: /'
mkdir -p $D/fmt
if [ -z "$BASE" ]; then
  $T $B/format_equal $IN $XED $D/fmt > $D/fmt.log 2>&1; echo "format_equal rc=$?"
else
  $T $B/format_equal $IN $XED $D/fmt $G/eq/$BASE/fmt > $D/fmt.log 2>&1; echo "format_equal rc=$?"
fi
tail -3 $D/fmt.log
$T $B/relocate_digest $IN > $D/reloc.log 2>&1; echo "relocate_digest rc=$?"
$T $B/relocate_compare $IN > $D/compare.log 2>&1; echo "relocate_compare rc=$?"; tail -1 $D/compare.log
if [ -n "$BASE" ]; then
  cmp $G/eq/$BASE/lines.txt $D/lines.txt && echo "encode lines identical to $BASE"
  diff <(sed 's/ packed=.*//' $G/eq/$BASE/enc.log) <(sed 's/ packed=.*//' $D/enc.log) > /dev/null && echo "encode summaries identical to $BASE"
  diff <(awk '{print $1,$2,$3,$4,$5,$6}' $G/eq/$BASE/reloc.log) <(awk '{print $1,$2,$3,$4,$5,$6}' $D/reloc.log) && echo "relocate digests identical to $BASE"
  diff <(grep -v 'µs\|ms' $G/eq/$BASE/compare.log) <(grep -v 'µs\|ms' $D/compare.log) > /dev/null && echo "relocate_compare output identical to $BASE"
fi
echo "eq $L done"
