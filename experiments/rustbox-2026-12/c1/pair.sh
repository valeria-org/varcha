#!/bin/bash
# pair.sh LABEL PAIRS STREAMS JOBS ROUNDS BIN_A BIN_B : alternating runs A B B A ... on core 5
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
R=$S/bench/run.sh
L=$1; N=$2; ST=$3; JO=$4; RO=$5; A=$6; B=$7
W=/home/claude/projects/varcha-ws/varcha-c1
cd $W
for i in $(seq 1 $N); do
  if [ $((i % 2)) = 1 ]; then order="a b"; else order="b a"; fi
  for x in $order; do
    if [ $x = a ]; then bin=$A; else bin=$B; fi
    MAXLOAD=80 $R c1-$L-$x$i 5 -- env VARCHA_BENCH_STREAMS=$ST VARCHA_BENCH_JOBS=$JO $bin target/inputs $RO 300000 target/inputs-vector target/inputs-legacy
  done
done
python3 - "$S/bench/out" "c1-$L" "$N" <<'PY'
import sys,glob,re,statistics as st
d,l,n=sys.argv[1],sys.argv[2],int(sys.argv[3])
res={}
for x in 'ab':
    for i in range(1,n+1):
        for line in open(f"{d}/{l}-{x}{i}.txt"):
            f=line.strip().split(',')
            if len(f)==5 and f[0]!='stream':
                res.setdefault((f[0],f[1],x),[]).append(float(f[2]))
keys=sorted({(s,j) for (s,j,x) in res}, key=lambda k:(k[0],k[1]))
print(f"{'stream':13s} {'job':10s} {'A':>7s} {'B':>7s} {'B/A':>6s}  A-runs / B-runs")
for s,j in keys:
    a=res.get((s,j,'a'),[]); b=res.get((s,j,'b'),[])
    ma,mb=st.median(a),st.median(b)
    print(f"{s:13s} {j:10s} {ma:7.2f} {mb:7.2f} {mb/ma:6.3f}  {' '.join(f'{v:.2f}' for v in a)} / {' '.join(f'{v:.2f}' for v in b)}")
PY
