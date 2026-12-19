import sys
def edit(p, old, new):
    s = open(p, encoding="utf-8", newline="").read()
    if s.count(old) != 1: sys.exit(f"{p}: found {s.count(old)} of {old[:60]!r}")
    open(p, "w", encoding="utf-8", newline="").write(s.replace(old, new))
edit("PERFORMANCE.md",
 "Measure raw decoding, full records,",
 "**Hosts, decided 15 December 2026.** One host decides the release gates' speed figures: rustbox, Linux 7.0 on a performance core of an Intel Core Ultra 7 265, with non-incremental builds. The user decided this on 15 December 2026: benchmarking on the server is enough, and no Windows benchmarks are needed. One host gives each gate one reading, measured on the tree being changed. Until then a gate also had to pass on Windows x64 on an Intel Core i5-9600KF; those Windows figures come from earlier trees and stay in [STATUS.md](STATUS.md) and the benchmark records as history, without deciding a gate. Windows remains a supported platform: its x64 SDK and wheel are still built and tested (gate E3), and the crates, bindings and packaging stay portable.\n\nMeasure raw decoding, full records,")
edit("README.md",
 "Several release gates are still open: decode speed against iced and yaxpeax (C1, C3), Windows re-measurement of formatting, A64 and C-interface speed (C4, C5, C6), and the A1 reference re-run and AArch64 packaging (A1, E3), which wait on downloads.",
 "Several release gates are still open: x86 decode speed against iced and yaxpeax (C1); formatting, A64 and C-interface speed (C4, C5, C6), which passed on earlier trees and are being measured again on the current one; the A1 reference re-run, which waits on a download; and packaging (E3), where the AArch64 checks wait on downloads and the Windows x64 SDK and wheel need a run on the current tree. Since 15 December 2026 one Linux host decides the speed gates, by the user's decision; Windows remains a supported platform, and its earlier timings are kept as history.")
print("ok")
