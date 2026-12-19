#!/bin/bash
# Usage: check.sh LABEL BINDIR [enc] [fmt] [reloc]
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c4s
IN=/home/claude/projects/varcha-ws/varcha/target/inputs
XED=/home/claude/projects/varcha-ws/varcha/target/xed-inventory/inputs.tsv
L=$1; B=$2; shift 2
mkdir -p $S/eq/$L
for what in "$@"; do
  case $what in
    enc)
      VARCHA_ENCODE_INST=1 taskset -c 8-19 $B/encode_digest $IN $XED $S/eq/$L/lines.txt > $S/eq/$L/enc.log 2>&1
      echo "encode_digest rc=$?"
      if [ $L != base ]; then
      cmp $S/eq/base/lines.txt $S/eq/$L/lines.txt && echo "encode lines identical"
      diff <(sed 's/ packed=.*//' $S/eq/base/enc.log) <(sed 's/ packed=.*//' $S/eq/$L/enc.log) > /dev/null && echo "encode summaries identical"
      fi
      grep -v "differ=0" $S/eq/$L/enc.log | grep differ= ;;
    fmt)
      mkdir -p $S/eq/$L/fmt
      if [ $L = base ]; then
        taskset -c 8-19 $B/format_equal $IN $XED $S/eq/base/fmt > $S/eq/$L/fmt.log 2>&1; echo "format_equal rc=$?"
      else
        taskset -c 8-19 $B/format_equal $IN $XED $S/eq/$L/fmt $S/eq/base/fmt > $S/eq/$L/fmt.log 2>&1
        echo "format_equal rc=$?"; tail -3 $S/eq/$L/fmt.log; rm -rf $S/eq/$L/fmt
      fi ;;
    reloc)
      taskset -c 8-19 $B/relocate_digest $IN > $S/eq/$L/reloc.log 2>&1
      echo "relocate_digest rc=$?"
      [ $L != base ] && diff <(awk "{print \$1,\$2,\$3,\$4,\$5,\$6}" $S/eq/base/reloc.log) <(awk "{print \$1,\$2,\$3,\$4,\$5,\$6}" $S/eq/$L/reloc.log) && echo "relocate digests identical"
      taskset -c 8-19 $B/relocate_compare $IN > $S/eq/$L/compare.log 2>&1
      echo "relocate_compare rc=$?"; tail -4 $S/eq/$L/compare.log ;;
  esac
done
