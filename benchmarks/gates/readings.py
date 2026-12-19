"""Gate readings from the output folders of measure.sh and pairs.sh.

    python3 -I -B benchmarks/gates/readings.py inst DIR   C1, C2 and C3 per run
    python3 -I -B benchmarks/gates/readings.py c4 DIR     C4 rows against iced
    python3 -I -B benchmarks/gates/readings.py c5 DIR     C5 against fARM64, LLVM-C, Capstone
    python3 -I -B benchmarks/gates/readings.py c6 DIR     C6 C batch against the Rust loop

`inst` reads the standing and gate runs in DIR (inst-K.txt and gate-K.txt). When DIR
holds pairs (a-K.txt and b-K.txt from pairs.sh) it reads the gates from the B
runs and also prints, per job, the median over pairs of B's time over A's on
each stream, with every stream 1.5% or more slower or faster.

Each cell is the median over runs with the range of single runs. A gate is
read strictly: every single run at or below the limit and every median below
it (C1 at 1.00, C2 at 1.25, C3 at 0.80, C4 and C5 at 1.00, C6 at 1.15).
"""
import glob
import os
import re
import statistics
import sys


def load(path):
    """The CSV rows of one run file: {(first field, second field): (third, fourth)}."""
    rows = {}
    for line in open(path):
        p = line.strip().split(",")
        if line.startswith("#") or len(p) != 5 or p[0] in ("stream", "file"):
            continue
        try:
            rows[(p[0], p[1])] = (float(p[2]), float(p[3]))
        except ValueError:
            pass
    return rows


def cell(v):
    return f"{statistics.median(v):.3f} ({min(v):.3f}-{max(v):.3f})"


def verdict(name, values, limit):
    worst_run = max(max(v) for v in values)
    worst_median = max(statistics.median(v) for v in values)
    ok = worst_run <= limit and worst_median < limit
    print(f"{name}: {'pass' if ok else 'MISS'} (highest run {worst_run:.3f}, highest median {worst_median:.3f}, limit {limit:.2f})")
    return ok


def ordered(keys, index):
    return list(dict.fromkeys(k[index] for k in keys))


def inst(d):
    pairs = sorted(glob.glob(os.path.join(d, "a-*.txt")))
    if pairs:
        ks = [re.search(r"a-(\d+)\.txt$", f).group(1) for f in pairs]
        P = [(load(os.path.join(d, f"a-{k}.txt")), load(os.path.join(d, f"b-{k}.txt")))
             for k in ks if os.path.exists(os.path.join(d, f"b-{k}.txt"))]
        runs = [b for _, b in P]
        print(f"{len(P)} pairs; gates from the B runs")
    else:
        files = glob.glob(os.path.join(d, "inst-*.txt")) + glob.glob(os.path.join(d, "gate-*.txt"))
        runs = [load(f) for f in sorted(files)]
        runs = [r for r in runs if r]
        P = []
        print(f"{len(runs)} runs")
    keys = list(runs[0])
    streams, jobs = ordered(keys, 0), ordered(keys, 1)
    t = lambda r, s, j: r[(s, j)][0]
    c1, c2, c3 = [], [], []
    print("stream        C1 inst-next             C2                       C3 lengths               C1 stream")
    for s in streams:
        fast = lambda r: min(t(r, s, "iced"), t(r, s, "yaxpeax"))
        a = [t(r, s, "inst-next") / fast(r) for r in runs]
        b = [t(r, s, "inst-next") / t(r, s, "iced") for r in runs]
        c1.append(a); c2.append(b)
        row = f"{s:13s} {cell(a):24s} {cell(b):24s}"
        with_lengths = [r for r in runs if (s, "lengths") in r]
        if with_lengths:
            c = [t(r, s, "lengths") / t(r, s, "iced") for r in with_lengths]
            c3.append(c)
            row += f" {cell(c):24s}"
        else:
            row += " " * 25
        with_stream = [r for r in runs if (s, "stream") in r]
        if with_stream:
            row += f" {cell([t(r, s, 'stream') / fast(r) for r in with_stream])}"
        print(row)
    ok = verdict("C1", c1, 1.00) & verdict("C2", c2, 1.25)
    if c3:
        ok &= verdict("C3", c3, 0.80)
    for j in jobs if P else []:
        if j in ("iced", "yaxpeax", "iced+ops"):
            continue
        meds, slow, fast_ = [], [], []
        for s in streams:
            if (s, j) not in P[0][0]:
                continue
            m = statistics.median(b[(s, j)][0] / a[(s, j)][0] for a, b in P)
            meds.append(m)
            if m >= 1.015:
                slow.append(f"{s} {m:.3f}")
            if m <= 0.985:
                fast_.append(f"{s} {m:.3f}")
        print(f"{j:15s} B/A {min(meds):.3f}-{max(meds):.3f}  slower: {', '.join(slow) or '-'}  faster: {', '.join(fast_) or '-'}")
    return ok


# The gate rows, on packed records (benchmarks/c4/README.md). The other rows,
# such as the shared record's and `format-fast-inst` through fmt::Write, are
# reported only.
C4 = ("format-intel-inst", "format-masm-inst", "format-nasm-inst", "format-gas-inst",
      "format-fast-bytes", "encode-inst", "info-inst", "relocate-bytes")


def c4(d):
    runs = [load(f) for f in sorted(glob.glob(os.path.join(d, "c4-*.txt")))]
    print(f"{len(runs)} runs; Varcha over iced in the same run")
    values = []
    for key in runs[0]:
        v = [r[key][0] / r[key][1] for r in runs]
        gate = key[1] in C4
        if gate:
            values.append(v)
        flag = "" if gate else "  (reported, not a gate row)"
        print(f"{key[0]:13s} {key[1]:20s} {cell(v)}{flag}")
    return verdict("C4 (gate rows against iced)", values, 1.00)


# Decoding (`compact`, `record`) and formatting (`record+print`, which decodes
# into an owned record and lists it, as fARM64's `farm+print` does) against
# each reference (benchmarks/arm/c5/README.md). `print`, which also builds the
# record with effects, is reported only.
C5 = [("compact", "farm"), ("record", "farm"), ("record+print", "farm+print"), ("compact", "llvm"),
      ("record+print", "llvm"), ("compact", "capstone"), ("record+print", "capstone"),
      ("record+print", "capstone+detail")]
C5_REPORTED = [("print", "farm+print"), ("print", "llvm")]


def c5(d):
    runs = [load(f) for f in sorted(glob.glob(os.path.join(d, "c5-*.txt")))]
    jobs = ordered(runs[0], 1)
    pairs = [(a, b) for a, b in C5 + C5_REPORTED if a in jobs and b in jobs]
    print(f"{len(runs)} runs")
    values = []
    for s in ordered(runs[0], 0):
        for a, b in pairs:
            v = [r[(s, a)][0] / r[(s, b)][0] for r in runs]
            gate = (a, b) in C5
            if gate:
                values.append(v)
            print(f"{s:10s} {a + ' / ' + b:30s} {cell(v)}{'' if gate else '  (reported)'}")
    return verdict("C5", values, 1.00)


def c6(d):
    rust = {}
    for f in sorted(glob.glob(os.path.join(d, "c6inst-*.txt"))):
        r = f.rsplit("-", 1)[1][:-4]
        for (s, j), v in load(f).items():
            if j == "inst":
                rust[(s, r)] = v[0]
    values = []
    print("stream        C batch / Rust inst      C batch with header and operands, ns")
    streams = list(dict.fromkeys(s for s, _ in rust))
    for s in streams:
        v, full = [], []
        for f in sorted(glob.glob(os.path.join(d, f"cbench-{s}-*.txt"))):
            r = f.rsplit("-", 1)[1][:-4]
            for (path, job), x in load(f).items():
                if job == "c-decode" and (s, r) in rust:
                    v.append(x[0] / rust[(s, r)])
                if job == "c-decode+fields":
                    full.append(x[0])
        if v:
            values.append(v)
            print(f"{s:13s} {cell(v):24s} {statistics.median(full):.2f}")
    return verdict("C6 (C batch within 15% of Rust)", values, 1.15)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("inst", "c4", "c5", "c6"):
        sys.exit(__doc__)
    sys.exit(0 if globals()[sys.argv[1]](sys.argv[2]) else 1)
