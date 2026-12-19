# shapecost.py SHAPES_BIN STREAM_PREFIX [TOP] : time each distinct instruction of a stream repeated, weight by frequency
import sys, collections, subprocess
binp, path = sys.argv[1], sys.argv[2]
top = int(sys.argv[3]) if len(sys.argv) > 3 else 40
b = open(path + '.bin', 'rb').read(); w = open(path + '.widths', 'rb').read()
at = 0; c = collections.Counter()
for k in w:
    c[b[at:at+k].hex()] += 1; at += k
n = sum(c.values())
shapes = [h for h, _ in c.most_common()]
res = {}
for i in range(0, len(shapes), 40):
    out = subprocess.run(['taskset', '-c', '3', binp, '64'] + shapes[i:i+40], capture_output=True, text=True).stdout
    for line in out.splitlines()[1:]:
        f = line.split(',')
        res[f[0]] = (f[1], float(f[2]), float(f[3]), float(f[4]))
tot = [0, 0, 0]
rows = []
for h, k in c.items():
    m, a, s, i = res[h]
    tot[0] += a * k; tot[1] += s * k; tot[2] += i * k
    rows.append((a * k, h, m, k, a, s, i))
print(f"{path}: n={n} weighted inst-next {tot[0]/n:.2f} summary {tot[1]/n:.2f} iced {tot[2]/n:.2f}")
rows.sort(reverse=True)
print(f"{'share':>6s} {'hex':24s} {'mn':10s} {'cnt':>4s} {'inext':>6s} {'summ':>6s} {'iced':>6s}")
for r in rows[:top]:
    print(f"{r[0]/tot[0]*100:5.1f}% {r[1]:24s} {r[2]:10s} {r[3]:4d} {r[4]:6.2f} {r[5]:6.2f} {r[6]:6.2f}")
