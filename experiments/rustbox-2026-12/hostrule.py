import sys
p = "STATUS.md"
s = open(p, encoding="utf-8", newline="").read()
def rep(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"expected {count} of {old[:70]!r}, found {n}")
    s = s.replace(old, new)

rep("Same host, matched runs, pinned and held-out streams, in ns per instruction or word. Each gate is measured on two hosts: **Windows** x64 on an Intel Core i5-9600KF (the [AMD64 stage run](benchmarks/stages/results/amd64/README.md) and each benchmark's Windows rounds) and **rustbox**, Linux 7.0 on a performance core of an Intel Core Ultra 7 265 (each benchmark's rustbox section, non-incremental builds). A gate passes only when it passes on both hosts; the Gap column lists a miss on either.",
    "Same host, matched runs, pinned and held-out streams, in ns per instruction or word. **rustbox decides each gate:** Linux 7.0 on a performance core of an Intel Core Ultra 7 265, with non-incremental builds (each benchmark's rustbox sections). The user decided this on 15 December 2026 ([below](#decided-on-14-december-2026)). Until then a gate also had to pass on **Windows** x64 on an Intel Core i5-9600KF (the [AMD64 stage run](benchmarks/stages/results/amd64/README.md) and each benchmark's Windows rounds). Those Windows figures come from earlier trees and stay below as history; they do not decide a gate. Windows remains a supported platform: E3 still builds and tests the Windows x64 SDK and wheel.")

# C1
rep("Windows has not measured the seventh, eighth or ninth round; those rounds moved vector heads into the loop, which slowed the scalar streams on that host in earlier rounds. |",
    "The Windows figures are from the fifth-round tree and are history. The decode rounds resumed on 15 December, when rustbox became the only deciding host. |")
# C2
rep("**rustbox:** passes on all fifteen streams after the sixth round; evex (1.20–1.24×) and mixed (1.13–1.20×) are the nearest, both misses before it. The Windows figures are from the fifth-round tree; the sixth round removed executed instructions on every stream it changed, so the 0.75–1.10× margin there should hold, but it has not been re-measured. |",
    "**rustbox:** passes on all fifteen streams after the [ninth round](benchmarks/inst/README.md#standing-after-the-ninth-round); mixed (1.09–1.19×) is the nearest. The Windows figures are from the fifth-round tree and are history. |")
# C3
old_c3_start = "| C3 | Length scan at most 0.8× iced | Partial |"
i = s.index(old_c3_start); j = s.index("\n", i)
s = s[:i] + "| C3 | Length scan at most 0.8× iced | Pass | **rustbox:** [length scan](benchmarks/inst/README.md#40-a-length-scan-compactdecoderscan_lengths), [ninth round](benchmarks/inst/README.md#standing-after-the-ninth-round) 2.92–5.92 **Windows (history):** [summary](benchmarks/inst/README.md#standing-after-the-fifth-round) 4.5–10.1. | **rustbox** (Core Ultra 7 265, three pairs after the [ninth round](benchmarks/inst/README.md#standing-after-the-ninth-round), whose code is the current tree's): the length scan `x86::CompactDecoder::scan_lengths` passes on all fifteen streams at 0.74× iced at most: mixed 0.68–0.74×, compiler32 0.69–0.71×, avx 0.65–0.69×, evex 0.65–0.67×, cpp 0.57×, the others 0.35–0.64×; after the [eighth round](benchmarks/inst/README.md#eighth-round-15-december-2026), 0.36–0.75×. It runs three length chains at once, the true one and two that start further ahead, and joins them where they meet, so the 23-cycle start-to-start chain overlaps; its long-mode head reads a 32 KB table built in a `const` block from the plain cache and checked against `recognize`, and every length and error equals `summary_at`'s (17,338,476 lengths and 370,920 errors, 0 mismatches). C, C++17 and Python bind it (`va_x86_scan_lengths`). The `summary` job, which also builds form IDs, flow and availability, stays reported: it misses on mixed (0.99–1.08×) and sits at the limit on cpp (0.79–0.80×). **Decided, 15 December 2026:** C3 passes, read from `scan_lengths` on rustbox. **Windows** (i5-9600KF, fifth-round tree, history): `summary` passed on all fifteen streams at 0.48–0.77×; `lengths` did not exist then. |" + s[j:]
# C4
rep("C4 passes on rustbox and stays Partial until Windows is measured after the fourth, fifth and sixth rounds. |",
    "These rustbox rows passed after the sixth C4 round; C4 stays Partial until they are measured again on the current tree, which the seventh to ninth decode rounds changed. The Windows figures are history. |")
# C5
rep("**Both hosts:** the requirement includes fARM64 for formatting. **Decision, 14 December 2026:** the user ruled that fARM64's formatter counts as a reference, so C5 stays Partial until Varcha's printing is at or below fARM64's on every stream on both hosts. Windows measured `print` at 1.56–2.18× fARM64 before the printing round and has no `record+print` run yet.",
    "The requirement includes fARM64 for formatting. **Decision, 14 December 2026:** the user ruled that fARM64's formatter counts as a reference. C5 stays Partial until the rustbox rows are measured again on the current tree, which the E1 renames and the second B2 and B3 round changed. Windows measured `print` at 1.56–2.18× fARM64 before the printing round (history).")
# C6
rep("vector and legacy streams. Windows still lacks a same-host Zydis run. |",
    "vector and legacy streams. These rustbox figures are from the 14 December tree; C6 stays Partial until they are measured again on the current tree. The Windows figures are history. |")
# decisions
rep("so no further rustbox round starts until it has.\n",
    "so no further rustbox round starts until it has. Superseded on 15 December by the next item: the rounds resumed.\n"
    "- **rustbox decides the speed gates (15 December, the user's decision).** The user: keep benchmarking on the server, Unix is enough, no Windows benchmarks are needed, and Windows stays supported. A performance gate (C1 to C7) now passes when it passes on rustbox; the rule that it must pass on both hosts is dropped. One host gives each gate one reading, measured on the tree being changed; the Windows i5-9600KF had not timed the last three decode rounds, the fourth to sixth C4 rounds or the C5 printing round, and the pause above waited only on it. The Windows figures stay in this ledger, in [PERFORMANCE.md](PERFORMANCE.md) and in the benchmark records as history from earlier trees. Windows support is unchanged: E3 still requires the Windows x64 SDK and wheel, which are checked on Windows on the current tree and again on the final one, and the crates, bindings and packaging scripts stay portable. C3 passes under this rule; C4, C5 and C6 are being measured again on the current tree, and the C1 rounds resumed.\n")
# waiting on the user: Windows host item
rep("- **Windows host:** a same-host Zydis run for C4 and C6 (the pinned 4.1.1 archives or the Zydis 5 checkout used on rustbox), the `x86_64-unknown-none` target for the x86-64 freestanding link, and re-measurement of every performance gate after the rustbox rounds (the sixth decode round, the fourth C4 round and the C5 printing round, which needs a `record+print` run).",
    "- **Windows host (E3 only):** the Windows x64 SDK and wheel build and test on the current tree, including the package-docs fix, and again on the final tree; the `x86_64-unknown-none` target for the x86-64 freestanding link there. No Windows speed runs are needed: rustbox decides the performance gates.")
open(p, "w", encoding="utf-8", newline="").write(s)
print("ok")
