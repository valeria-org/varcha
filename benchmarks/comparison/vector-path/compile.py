"""Time all-feature x86 metadata for two revisions against one existing core rlib."""

import argparse
import csv
from pathlib import Path
import statistics
import subprocess
from time import perf_counter_ns


def measure(before, after, core, out):
    out.mkdir(parents=True, exist_ok=True)
    with (out / "metadata.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["trial", "revision", "elapsed_ns"])
        flags = [flag for feature in ["format", "info", "encode", "asm", "relocate"]
                 for flag in ["--cfg", f'feature="{feature}"']]
        data = {"before": [], "after": []}
        order = ["before", "after", "after", "before"]
        for trial, side in enumerate(order * 2):
            tree = before if side == "before" else after
            cmd = ["rustc", "--edition=2024", "-O", "-C", "codegen-units=1",
                   "--out-dir", out, tree / "backends/x86/src/lib.rs", "--crate-name",
                   "measured_x86", "--crate-type=rlib", "--emit=metadata",
                   "--extern", f"varcha_core={core}", *flags]
            start = perf_counter_ns()
            subprocess.run(cmd, check=True)
            ns = perf_counter_ns() - start
            writer.writerow([trial, side, ns])
            file.flush()
            data[side].append(ns)
        for side, samples in data.items():
            print("metadata", side, "median ms", round(statistics.median(samples) / 1e6, 2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("core", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    measure(args.before.resolve(), args.after.resolve(), args.core.resolve(),
            args.out.resolve())
