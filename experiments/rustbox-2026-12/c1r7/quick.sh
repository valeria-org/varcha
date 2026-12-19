#!/bin/bash
# quick.sh LABEL BIN... : one run per binary in order A B C ... then reverse, on core 3; prints medians per binary
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
T=/home/claude/projects/varcha-ws/varcha/target
L=$1; shift
ST=${ST:-mixed,cpp,sse,avx,evex,backend}; JO=${JO:-iced,inst-next,summary}; RO=${RO:-7}
bins=("$@"); n=${#bins[@]}
order=$(seq 0 $((n-1))); rorder=$(seq $((n-1)) -1 0)
k=0
for o in "$order" "$rorder" "$order"; do
  k=$((k+1))
  for i in $o; do
    MAXLOAD=80 $S/bench/run.sh c1r7-$L-$i-$k 3 -- env VARCHA_BENCH_STREAMS=$ST VARCHA_BENCH_JOBS=$JO ${bins[$i]} $T/inputs $RO 300000 $T/inputs-vector $T/inputs-legacy
  done
done
python3 $S/c1r7/quicktab.py "$S/bench/out" "c1r7-$L" "$n" 3; exit 0
python3 - "$S/bench/out" "c1r7-$L" "$n" <<'PY'
import sys, statistics as st, re
d, l, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
res = {}
for i in range(n):
    for k in (1, 2, 3):
        for line in open(f"{d}/{l}-{i}-{k}.txt"):
            if line.startswith('# label'):
                m = re.search(r'load_before=(\S+)', line)
            f = line.strip().split(',')
            if len(f) == 5 and f[0] != 'stream':
                res.setdefault((f[0], f[1]), {}).setdefault(i, []).append(float(f[2]))
print(f"{'stream':9s} {'job':10s} " + " ".join(f"{'b'+str(i):>16s}" for i in range(n)))
for (s, j), v in res.items():
    base = st.median(v[0])
    print(f"{s:9s} {j:10s} " + " ".join(f"{st.median(v[i]):6.2f} ({st.median(v[i])/base:5.3f}) " for i in range(n)))
PY
