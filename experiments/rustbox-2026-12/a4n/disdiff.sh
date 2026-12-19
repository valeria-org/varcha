#!/bin/bash
# disdiff.sh A B PATTERN: compare normalized disassembly of every symbol matching PATTERN in both binaries
A=$1; B=$2; P=$3
dis() { objdump -d --no-show-raw-insn -C --start-address=$((16#$2)) --stop-address=$((16#$2 + 16#$3)) $1 | tail -n +8 | sed -E 's/^ *[0-9a-f]+:\t//; s/[0-9a-f]{5,} <[^>]*>/ADDR/g; s/0x[0-9a-f]{5,}/ADDR/g; s/<[^>]*>/<>/g'; }
nm -C -S $A | grep -E " [tT] " | grep -E "$P" | sed 's/, varcha_x86::print::Listing>/>/' | awk '{a=$1; s=$2; $1=$2=$3=""; print substr($0,4) "\t" a "\t" s}' | sort > /tmp/da.txt
nm -C -S $B | grep -E " [tT] " | grep -E "$P" | sed 's/, varcha_x86::print::Listing>/>/' | awk '{a=$1; s=$2; $1=$2=$3=""; print substr($0,4) "\t" a "\t" s}' | sort > /tmp/db.txt
same=0; differ=0
while IFS=$'\t' read -r name a s; do
  line=$(grep -F -x -- "$name" <(cut -f1 /tmp/db.txt) >/dev/null && grep -F -- "$name	" /tmp/db.txt | head -1)
  [ -z "$line" ] && { echo "only in A: $name"; continue; }
  b=$(echo "$line" | cut -f2); t=$(echo "$line" | cut -f3)
  if diff -q <(dis $A $a $s) <(dis $B $b $t) >/dev/null; then same=$((same+1)); else differ=$((differ+1)); echo "differs: $name"; fi
done < /tmp/da.txt
echo "identical $same, different $differ"
