# shapecyc.py MODE STREAM BIN_A BIN_B [JOB] : cycles per record of each distinct instruction (repeated) for two binaries, weighted
import sys, collections, subprocess
mode, path, A, B = sys.argv[1:5]
job = sys.argv[5] if len(sys.argv) > 5 else 'stream'
S = '/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7'
b = open(path + '.bin', 'rb').read()
import os
wpath = path + '.widths'
if os.path.exists(wpath):
    w = open(wpath, 'rb').read()
else:
    sys.exit('no widths')
at = 0; c = collections.Counter()
for k in w:
    c[b[at:at+k].hex()] += 1; at += k
def cyc(binp, h):
    out = subprocess.run([S + '/cyc.sh', binp, mode, job, h, '100'], capture_output=True, text=True).stdout
    f = out.split()
    return float(f[1]), float(f[3])
rows = []; ta = tb = ia = ib = 0; n = sum(c.values())
for h, k in c.most_common():
    try:
        ca, xa = cyc(A, h); cb, xb = cyc(B, h)
    except Exception as e:
        continue
    ta += ca * k; tb += cb * k; ia += xa * k; ib += xb * k
    rows.append(((cb - ca) * k, h, k, ca, cb, xa, xb))
print(f"weighted cycles A {ta/n:.2f} B {tb/n:.2f}  instructions A {ia/n:.2f} B {ib/n:.2f}")
rows.sort(reverse=True)
for r in rows[:15]:
    print(f"{r[0]/n:+6.3f} {r[1]:20s} x{r[2]:3d} cyc {r[3]:6.2f} -> {r[4]:6.2f}  ins {r[5]:6.1f} -> {r[6]:6.1f}")
