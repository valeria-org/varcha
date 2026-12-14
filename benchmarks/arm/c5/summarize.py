"""Summarize C5 sample files: medians per stream and job for each build.

Usage: summarize.py LABEL=samples.csv[,samples.csv...] ...
Each sample file comes from `c5 --samples`. Prints one table in Markdown with
the median ns per word of every build and job, and checks that every build
saw the same checksums for the same stream and job within a file set.
"""
import csv
import statistics
import sys
from collections import defaultdict

ORDER = ["backend", "isolated", "mixed", "simd", "sve", "sme",
         "inv-base", "inv-simd", "inv-sve", "inv-sme"]


def load(paths):
    cells = defaultdict(list)
    sums = defaultdict(set)
    for path in paths:
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                key = (row["stream"], row["engine"])
                cells[key].append(float(row["ns_per_word"]))
                sums[key].add(row["checksum"])
    return cells, sums


def main():
    builds = []
    for arg in sys.argv[1:]:
        label, files = arg.split("=", 1)
        cells, sums = load(files.split(","))
        for key, seen in sums.items():
            # Checksums depend on the number of passes, which is fixed per
            # stream, so one value per cell is expected within a build.
            if len(seen) != 1:
                raise SystemExit(f"{label}: inconsistent checksums for {key}")
        builds.append((label, cells))
    jobs = []
    for _, cells in builds:
        for _, job in cells:
            if job not in jobs:
                jobs.append(job)
    print("| Stream | Job | " + " | ".join(label for label, _ in builds) + " |")
    print("|---|---|" + "---:|" * len(builds))
    for stream in ORDER:
        for job in jobs:
            vals = []
            for _, cells in builds:
                v = cells.get((stream, job))
                vals.append(f"{statistics.median(v):.2f}" if v else "")
            if any(vals):
                print(f"| {stream} | {job} | " + " | ".join(vals) + " |")


if __name__ == "__main__":
    main()
