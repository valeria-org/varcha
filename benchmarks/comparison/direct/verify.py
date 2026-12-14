"""Verify the recorded direct-reader and output-slot samples without compiling any decoder."""

import csv
from collections import defaultdict
from pathlib import Path
from statistics import median


HERE = Path(__file__).resolve().parent
STREAMS = "sse avx evex backend cpp holdout mixed".split()
PROFILES = ("default", "intel-i9-13900-p", "amd-ryzen-9-3900x")


def rows(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.reader(file))


def check(suite, stages, cycles, audit):
    data = rows(HERE / f"{suite}.csv")
    header, data = data[0], data[1:]
    paired = suite != "operand"
    expanded = suite == "expanded"
    floor = 100000 if expanded else 65536
    streams = [(name, profile) for name in STREAMS
               for profile in (PROFILES if expanded and name == "backend" else ("default",))]
    if len(data) != cycles * len(streams) * len(stages) * (2 if paired else 1):
        raise ValueError(f"{suite} sample count")
    checksums = {}
    groups = defaultdict(list)
    index = 0
    operations = 0
    for cycle in range(cycles):
        sides = ["before", "after"] if paired else [None]
        flip = cycle % 4 in (1, 2) if expanded else cycle % 2 == 1
        if flip:
            sides.reverse()
        for j in range(len(streams)):
            name, profile = streams[(cycle + j) % len(streams)]
            count, default_checksum = audit[name]
            passes = (floor + count - 1) // count
            for slot in range(len(stages)):
                stage = stages[(cycle + slot) % len(stages)]
                for side in sides:
                    row = dict(zip(header, data[index], strict=True))
                    index += 1
                    actual = (row["stream"], row.get("profile", "default"), row["stage"], row.get("revision"),
                              int(row["round"]), int(row.get("slot", slot)), int(row["passes"]),
                              int(row["instructions" if expanded else "count"]))
                    if actual != (name, profile, stage, side, cycle, slot, passes, count):
                        raise ValueError(f"{suite} sample {index} rotation or count")
                    checksum = int(row["checksum"])
                    expected = default_checksum if profile == "default" else checksums.setdefault(profile, checksum)
                    if checksum != expected:
                        raise ValueError(f"{suite} sample {index} checksum")
                    ns = int(row["elapsed_ns"]) / (passes * count)
                    if ns <= 0 or f"{ns:.4f}" != row["ns_per_instruction"]:
                        raise ValueError(f"{suite} sample {index} elapsed time")
                    groups[name, profile, stage, side].append(ns)
                    operations += passes * count

    if paired:
        table = [["stream", "profile", "stage", "before", "after", "change_percent"]]
        for name, profile in streams:
            for stage in stages:
                a, b = [median(groups[name, profile, stage, side]) for side in ("before", "after")]
                table.append([name, profile, stage, f"{a:.2f}", f"{b:.2f}", f"{100 * (b/a - 1):.1f}"])
    else:
        table = [["stream", *stages]]
        for name, profile in streams:
            table.append([name, *(f"{median(groups[name, profile, stage, None]):.2f}" for stage in stages)])
    if table != rows(HERE / f"{suite}-medians.csv"):
        raise ValueError(f"{suite} median table")
    print(suite, index, "samples", operations, "decodes")


def main():
    # The independent Zydis gate checked availability for every default
    # instruction. These timed loops include that bit once per instruction.
    data = rows(HERE.parents[1] / "zydis/windows/checks.csv")
    audit = {}
    for fields in data[1:]:
        item = dict(zip(data[0], fields, strict=True))
        n = int(item["instructions"])
        audit[item["stream"]] = n, int(item["varcha_sum"]) + n
    check("packed", "Summary Compact Mnemonic Operands Fields Expand ExpandFields Direct".split(), 16, audit)
    check("expanded", "Raw RawFields Full Reuse Expand ExpandFields Compact".split(), 14, audit)
    check("operand", "before_operands after_operands into_operands before_both after_both into_both".split(), 18, audit)


if __name__ == "__main__":
    main()
