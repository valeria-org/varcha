import sys, glob, os, statistics as st
d = sys.argv[1]; jobs = sys.argv[2:] or ["inst-next", "summary", "lengths", "iced"]
def load(f):
    r = {}
    for line in open(f):
        p = line.strip().split(",")
        if len(p) == 5 and p[0] != "stream" and not line.startswith("#"):
            try: r[(p[0], p[1])] = float(p[2])
            except ValueError: pass
    return r
ks = sorted(int(os.path.basename(f)[2:-4]) for f in glob.glob(os.path.join(d, "a-*.txt")))
runs = [(load(os.path.join(d, f"a-{k}.txt")), load(os.path.join(d, f"b-{k}.txt"))) for k in ks]
streams = []
for (s, j) in runs[0][0]:
    if s not in streams: streams.append(s)
print("stream," + ",".join(f"{j} raw" for j in jobs))
for s in streams:
    row = [s]
    for j in jobs:
        rs = [b[(s, j)] / a[(s, j)] for a, b in runs if (s, j) in a]
        row.append(f"{st.median(rs):.3f} ({min(rs):.3f}-{max(rs):.3f})")
    print(",".join(row))
