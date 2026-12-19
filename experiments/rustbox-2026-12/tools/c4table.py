"""Combine the three Zydis C4 runs with the paired varcha-c4 runs."""
import csv, sys
from pathlib import Path
W = Path("/home/claude/projects/varcha-ws/varcha-zydis/target/zydis-rustbox-c4")
O = Path("/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out")
rows = {"format-intel-inst": "format-intel", "format-gas-inst": "format-att", "encode-inst": "encode"}
z, v, i = {}, {}, {}
for n in (1, 2, 3, 4, 5, 6):
    for r in csv.DictReader(open(W / f"c4-medians-r{n}.csv")):
        for op in ("format-intel", "format-att", "encode", "encode-decoded"):
            z.setdefault((r["stream"], op), []).append(float(r[op]))
    lines = [l for l in (O / f"varcha-c4-r{n}.txt").read_text().splitlines() if l and not l.startswith("#")]
    for r in csv.DictReader(lines):
        v.setdefault((r["stream"], r["operation"]), []).append(float(r["varcha_ns"]))
        i.setdefault((r["stream"], r["operation"]), []).append(float(r["iced_ns"]))
mean = lambda x: sum(x) / len(x)
print("| Stream | Row | Varcha | iced | Zydis | Varcha / Zydis | Zydis / iced |")
for s in ("mixed", "backend", "cpp", "holdout"):
    for row, op in rows.items():
        a, b, c = v[s, row], i[s, row], z[s, op]
        ratios = [x / y for x, y in zip(a, c)]
        zi = [y / x for x, y in zip(b, c)]
        print(f"| {s} | {row} | {mean(a):.1f} | {mean(b):.1f} | {mean(c):.1f} | {min(ratios):.2f}–{max(ratios):.2f} | {min(zi):.2f}–{max(zi):.2f} |")
print()
for s in ("mixed", "backend", "cpp", "holdout"):
    print(s, "encode-decoded", [f"{x:.2f}" for x in z[s, "encode-decoded"]], "encode", [f"{x:.2f}" for x in z[s, "encode"]],
          "intel", [f"{x:.2f}" for x in z[s, "format-intel"]], "att", [f"{x:.2f}" for x in z[s, "format-att"]])
    for row in rows:
        print("   ", row, "varcha", v[s, row], "iced", i[s, row])
