"""Summarize the rustbox baseline runs: medians of per-run medians and ratio ranges."""
import sys
from pathlib import Path
from statistics import median

OUT = Path(sys.argv[1])
RUNS = sys.argv[2].split(",") if len(sys.argv) > 2 else ["1", "2", "3"]


def rows(path, width):
    for line in path.read_text().splitlines():
        p = line.strip().split(",")
        if len(p) == width and not line.startswith("#") and p[0] != "stream":
            yield p


def inst():
    runs = []
    for r in RUNS:
        d = {}
        for s, e, med, lo, hi in rows(OUT / f"inst-{r}.txt", 5):
            d[(s, e)] = float(med)
        runs.append(d)
    streams = list(dict.fromkeys(s for s, _ in runs[0]))
    cols = ["iced", "yaxpeax", "inst-next", "summary", "compact", "inst", "full",
            "iced+ops", "inst+access", "inst+kinds", "stream"]
    print("| Stream | " + " | ".join(cols) + " | C1 | C2 | C3 |")
    print("|---|" + "---:|" * (len(cols) + 3))
    for s in streams:
        med = {c: median(d[(s, c)] for d in runs) for c in cols}
        c1 = [d[(s, "inst-next")] / min(d[(s, "iced")], d[(s, "yaxpeax")]) for d in runs]
        c2 = [d[(s, "inst-next")] / d[(s, "iced")] for d in runs]
        c3 = [d[(s, "summary")] / d[(s, "iced")] for d in runs]
        rng = lambda v: f"{min(v):.2f}–{max(v):.2f}" if f"{min(v):.2f}" != f"{max(v):.2f}" else f"{v[0]:.2f}"
        print(f"| {s} | " + " | ".join(f"{med[c]:.2f}" for c in cols)
              + f" | {rng(c1)} | {rng(c2)} | {rng(c3)} |")


def c4():
    runs = []
    for r in RUNS:
        d = {}
        for s, op, v, i, ratio in rows(OUT / f"c4-{r}.txt", 5):
            d[(s, op)] = (float(v), float(i))
        runs.append(d)
    keys = list(runs[0])
    print("| Stream | Row | Varcha | iced | Ratio range |")
    print("|---|---|---:|---:|---:|")
    for k in keys:
        v = median(d[k][0] for d in runs)
        i = median(d[k][1] for d in runs)
        rs = [d[k][0] / d[k][1] for d in runs]
        print(f"| {k[0]} | {k[1]} | {v:.1f} | {i:.1f} | {min(rs):.2f}–{max(rs):.2f} |")


def c5():
    runs = []
    for r in RUNS:
        d = {}
        for s, e, med, lo, hi in rows(OUT / f"c5-{r}.txt", 5):
            d[(s, e)] = float(med)
        runs.append(d)
    streams = list(dict.fromkeys(s for s, _ in runs[0]))
    cols = ["compact", "record", "farm", "print", "farm+print", "llvm"]
    print("| Stream | " + " | ".join(cols) + " | compact/farm | record/farm | print/llvm | print/farm+print |")
    print("|---|" + "---:|" * (len(cols) + 4))
    for s in streams:
        med = {c: median(d[(s, c)] for d in runs) for c in cols}
        def rng(a, b):
            v = [d[(s, a)] / d[(s, b)] for d in runs]
            return f"{min(v):.2f}–{max(v):.2f}"
        print(f"| {s} | " + " | ".join(f"{med[c]:.2f}" for c in cols)
              + f" | {rng('compact', 'farm')} | {rng('record', 'farm')} | {rng('print', 'llvm')} | {rng('print', 'farm+print')} |")


def cbench():
    inst = {}
    for r in RUNS:
        for s, e, med, lo, hi in rows(OUT / f"inst-{r}.txt", 5):
            if e == "inst":
                inst.setdefault(s, []).append(float(med))
    print("| Stream | Rust `inst` | C batch | C batch with header and operands | C / Rust |")
    print("|---|---:|---:|---:|---:|")
    for s in ["mixed", "backend", "cpp", "holdout"]:
        dec, fields = [], []
        for r in RUNS:
            for name, job, med, lo, hi in rows(OUT / f"cbench-{s}-{r}.txt", 5):
                (dec if job == "c-decode" else fields).append(float(med))
        rs = [c / i for c, i in zip(dec, inst[s])]
        print(f"| {s} | {median(inst[s]):.2f} | {median(dec):.2f} | {median(fields):.2f} | {min(rs):.2f}–{max(rs):.2f} |")


for name in sys.argv[3:] if len(sys.argv) > 3 else ["inst", "c4", "c5", "cbench"]:
    print(f"\n### {name}\n")
    globals()[name]()
