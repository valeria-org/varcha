#!/bin/bash
# show.sh field ref [n]
awk -F'\t' -v f="$1" -v r="$2" '$2==f && $3==r && $4=="OPEN"' /home/claude/projects/varcha-ws/varcha-zydis/target/a5ref/diffs.tsv | awk -F'\t' '{split($6,a," "); m=a[1]; if (m ~ /^\{/) m=a[2]; k=m" | "$7" | "$8; c[k]++; if(!(k in e)) e[k]=$1" "$5" "$6} END {for (k in c) print c[k]"\t"k"\t"e[k]}' | sort -t$'\t' -k1 -rn | head -${3:-40}
