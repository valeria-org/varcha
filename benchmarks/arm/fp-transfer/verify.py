"""Verify the stored A64 decode samples, rotation, checksums and paired medians."""

from collections import defaultdict
import csv
from pathlib import Path
from statistics import median


HERE = Path(__file__).resolve().parent
MODES = ("id", "record")
ENGINES = ("Archived", "Full", "ArchivedCompact", "ArchivedExpand", "ArchivedScan",
           "Compact", "Expand", "Scan", "Farm")
STAGES = (("Archived", "Full"), ("ArchivedCompact", "Compact"),
          ("ArchivedExpand", "Expand"), ("ArchivedScan", "Scan"))


def read(name, directory=HERE):
    with (directory / name).open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def check(directory=HERE):
    streams = {s["stream"]: int(s["instructions"]) for s in read("streams.csv", directory)}
    data = read("samples.csv", directory)
    samples = defaultdict(list)
    checksums = {}
    total = index = 0
    n = len(ENGINES)
    if len(data) != len(streams) * 2 * n * n * 3:
        raise ValueError("sample count")
    for stream, count in streams.items():
        passes = (131072 + count - 1) // count
        for r in range(n * 3):
            for lane in range(2):
                mode = MODES[(lane + r) % 2]
                for slot in range(n):
                    engine = ENGINES[(slot + r) % n]
                    row = data[index]
                    index += 1
                    seen = row["stream"], row["mode"], row["engine"]
                    sizes = int(row["round"]), int(row["slot"]), int(row["passes"]), int(row["count"])
                    if seen != (stream, mode, engine) or sizes != (r, slot, passes, count):
                        raise ValueError(f"rotation or count at sample {index}")
                    ns = int(row["elapsed_ns"])
                    checksum = int(row["checksum"])
                    key = stream, engine == "Farm"
                    if ns <= 0 or checksum != checksums.setdefault(key, checksum):
                        raise ValueError(f"checksum or time at sample {index}")
                    samples[seen].append(ns / (passes * count))
                    total += passes * count
    medians = []
    paired = []
    for stream in streams:
        for mode in MODES:
            for engine in ENGINES:
                series = samples[stream, mode, engine]
                medians.append(dict(stream=stream, mode=mode, engine=engine,
                                    minimum=f"{min(series):.2f}", median=f"{median(series):.2f}",
                                    maximum=f"{max(series):.2f}"))
            for old, new in STAGES:
                a, b = [median(samples[stream, mode, stage]) for stage in (old, new)]
                paired.append(dict(stream=stream, mode=mode, stage=new, before=f"{a:.2f}", after=f"{b:.2f}",
                                   change_percent=f"{100 * (b/a - 1):.1f}"))
    return index, total, medians, paired


if __name__ == "__main__":
    size, total, medians, paired = check()
    if medians != read("medians.csv") or paired != read("paired.csv"):
        raise ValueError("recorded medians differ from samples")
    print(f"{size} samples covering {total} instructions verified")
