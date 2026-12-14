"""Audit timing order, counts, checksums and medians for the CPU-profile comparison."""

import csv
from collections import defaultdict
from pathlib import Path
from statistics import median


HERE = Path(__file__).resolve().parent
STREAMS = ("sse", "avx", "evex", "backend", "cpp", "holdout", "mixed")
PROFILES = ("default", "intel-i9-13900-p", "amd-ryzen-9-3900x")
STAGES = ("compact", "summary")
SIDES = ("before", "after")


def read(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def main():
    frozen = {row["stream"]: row for row in read(HERE.parents[1] / "zydis/windows/checks.csv")}
    inputs = [(stream, cpu) for stream in STREAMS for cpu in PROFILES]
    samples = read(HERE / "profiles.csv")
    if len(samples) != 16 * len(inputs) * len(STAGES) * len(SIDES):
        raise ValueError("unexpected number of samples")
    groups = defaultdict(list)
    checked = {}
    total = index = 0
    for cycle in range(16):
        for slot in range(len(inputs)):
            name, cpu = inputs[(slot + cycle) % len(inputs)]
            order = [(stage, revision) for stage in STAGES for revision in SIDES]
            if cycle % 2:
                order.reverse()
            if cycle % 4 >= 2:
                order = order[2:] + order[:2]
            count = int(frozen[name]["instructions"])
            passes = (300000 + count - 1) // count
            for stage, revision in order:
                row = samples[index]
                index += 1
                ids = row["stream"], row["profile"], row["stage"], row["revision"]
                sizes = int(row["round"]), int(row["instructions"]), int(row["passes"])
                if ids != (name, cpu, stage, revision) or sizes != (cycle, count, passes):
                    raise ValueError(f"rotation or count at sample {index}")
                record = int(row["unavailable"]), int(row["checksum"])
                if not 0 <= record[0] <= count or record != checked.setdefault((name, cpu), record):
                    raise ValueError(f"availability or checksum at sample {index}")
                if cpu == "default" and record != (0, int(frozen[name]["varcha_sum"]) + count):
                    raise ValueError(f"default profile differs from independent check for {name}")
                ns = int(row["elapsed_ns"]) / (passes * count)
                if ns <= 0 or f"{ns:.4f}" != row["ns_per_instruction"]:
                    raise ValueError(f"elapsed time at sample {index}")
                groups[ids].append(ns)
                total += passes * count

    expected = []
    for name, cpu in inputs:
        for stage in STAGES:
            a, b = [median(groups[name, cpu, stage, revision]) for revision in SIDES]
            expected.append(dict(stream=name, profile=cpu, stage=stage,
                                 unavailable=str(checked[name, cpu][0]),
                                 before=f"{a:.2f}", after=f"{b:.2f}",
                                 change_percent=f"{100 * (b/a - 1):.1f}"))
    if expected != read(HERE / "profiles-medians.csv"):
        raise ValueError("profile medians")
    print(f"{len(samples)} samples, {total} instructions, {len(expected)} medians verified")


if __name__ == "__main__":
    main()
