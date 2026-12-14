"""Recheck rotation, counts and checksums, then report median ns per instruction."""

from argparse import ArgumentParser
import csv
from pathlib import Path
from statistics import median


STAGES = ("summary", "minimal", "compact", "context", "operands", "visible", "expanded", "full")


def rows(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def summarize(out, rounds=16, minimum=65536):
    if rounds <= 0 or rounds % len(STAGES) != 0 or minimum <= 0:
        raise ValueError("use complete rotations of eight rounds and a positive instruction floor")
    checks = rows(out / "checks.csv")
    samples = rows(out / "samples.csv")
    if not checks or len(samples) != rounds * len(checks) * len(STAGES):
        raise ValueError("incomplete sample set")
    if len({c["stream"] for c in checks}) != len(checks):
        raise ValueError("duplicate stream")
    cells = {(c["stream"], stage): [] for c in checks for stage in STAGES}
    index = 0
    for cycle in range(rounds):
        for j in range(len(checks)):
            c = checks[(cycle + j) % len(checks)]
            count = int(c["instructions"])
            passes = (minimum + count - 1) // count
            for slot in range(len(STAGES)):
                step = (slot + cycle) % len(STAGES)
                stage = STAGES[step]
                native = "zydis_sum" if step % 2 else "varcha_sum"
                s = samples[index]
                index += 1
                expected = c["stream"], c["bits"], cycle, slot, stage, passes, passes * count, c[native]
                actual = (s["stream"], s["bits"], int(s["round"]), int(s["slot"]), s["stage"],
                          int(s["passes"]), int(s["instructions"]), s["checksum"])
                if expected != actual or int(s["ns"]) <= 0:
                    raise ValueError(f"sample {index} disagrees with preflight or rotation")
                cells[(c["stream"], stage)].append(int(s["ns"]) / (passes * count))
    with (out / "medians.csv").open("w", newline="", encoding="utf-8") as result:
        writer = csv.writer(result, lineterminator="\n")
        writer.writerow(("stream", "bits", *STAGES))
        for c in checks:
            name = c["stream"]
            ns = (f"{median(cells[name, stage]):.2f}" for stage in STAGES)
            writer.writerow((name, c["bits"], *ns))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--rounds", default=16, type=int)
    parser.add_argument("--minimum", default=65536, type=int)
    args = parser.parse_args()
    summarize(args.out, args.rounds, args.minimum)
