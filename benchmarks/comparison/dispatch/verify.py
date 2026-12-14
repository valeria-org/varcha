"""Verify the stored dispatch comparison samples without any decoder libraries."""

import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import median


HERE = Path(__file__).resolve().parent
STREAMS = ("sse", "avx", "evex", "backend", "cpp", "holdout", "mixed")
CONTROL = {"lock": (775, 52224567), "alignment": (1199, 54463170)}
STAGES = ("Summary", "Compact", "Mnemonic", "Operands", "Fields", "Expand", "ExpandFields", "Direct")
PROFILES = ("default", "intel-i9-13900-p", "amd-ryzen-9-3900x")
ENGINES = ("Archived", "Full", "Compact", "Expand", "Summary", "Iced", "Yaxpeax")


def read(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def check_pairs(name, audit, profiles=False):
    stages = ("compact", "summary") if profiles else STAGES
    cpus = PROFILES if profiles else ("default",)
    count_field = "instructions" if profiles else "count"
    floor = 300000 if profiles else 65536
    groups = defaultdict(list)
    checked = {}
    total = 0
    data = read(HERE / f"{name}.csv")
    for row in data:
        stream, cpu = row["stream"], row.get("profile", "default")
        stage, revision = row["stage"], row["revision"]
        count, expected_sum = audit[stream]
        passes = (floor + count - 1) // count
        key = stream, cpu, stage, revision
        samples = groups[key]
        if (cpu not in cpus or stage not in stages or revision not in ("before", "after")
                or int(row[count_field]) != count or int(row["passes"]) != passes
                or int(row["round"]) != len(samples)):
            raise ValueError(f"{name} sample order or count for {key}")
        record = int(row.get("unavailable", "0")), int(row["checksum"])
        if (not 0 <= record[0] <= count or record != checked.setdefault((stream, cpu), record)
                or cpu == "default" and record != (0, expected_sum)):
            raise ValueError(f"{name} checksum or availability for {key}")
        ns = int(row["elapsed_ns"]) / (passes * count)
        if ns <= 0 or f"{ns:.4f}" != row["ns_per_instruction"]:
            raise ValueError(f"{name} elapsed time for {key}")
        samples.append(ns)
        total += passes * count

    expected = []
    for stream in audit:
        for cpu in cpus:
            for stage in stages:
                sides = [groups[stream, cpu, stage, side] for side in ("before", "after")]
                if any(len(side) != 16 for side in sides):
                    raise ValueError(f"{name} missing or extra samples")
                a, b = map(median, sides)
                row = dict(stream=stream, profile=cpu, stage=stage, before=f"{a:.2f}", after=f"{b:.2f}",
                           change_percent=f"{100 * (b/a - 1):.1f}")
                if profiles:
                    row["unavailable"] = str(checked[stream, cpu][0])
                expected.append(row)
    if expected != read(HERE / f"{name}-medians.csv"):
        raise ValueError(f"{name} median table")
    print(f"{name}, {len(data)} samples, {total} instructions verified")


def reference_engines(stream):
    return ENGINES[:-1] if stream == "cpp512" else ENGINES


def check_references(audit):
    data = read(HERE / "references.csv")
    samples = defaultdict(list)
    total = 0
    for row in data:
        stream, mode, engine = row["stream"], row["mode"], row["engine"]
        group = samples[stream, mode, engine]
        count = audit[stream][0]
        passes = (131072 + count - 1) // count
        ns = float(row["ns_per_instruction"])
        if (mode not in ("id", "record") or engine not in reference_engines(stream)
                or int(row["round"]) != len(group)
                or ns <= 0 or int(row["passes"]) != passes):
            raise ValueError("reference time or sample order")
        group.append(ns)
        total += passes * count
    expected = []
    for stream in audit:
        for mode in ("id", "record"):
            for engine in reference_engines(stream):
                group = samples[stream, mode, engine]
                if len(group) != 2 * len(reference_engines(stream)):
                    raise ValueError("missing or extra reference samples")
                count = audit[stream][0]
                expected.append(dict(stream=stream, mode=mode, engine=engine,
                                     passes=str((131072 + count - 1) // count),
                                     minimum=f"{min(group):.2f}", median=f"{median(group):.2f}",
                                     maximum=f"{max(group):.2f}"))
    if expected != read(HERE / "references-medians.csv"):
        raise ValueError("reference median table")
    print(f"references, {len(data)} samples, {total} instructions verified")


def check_fields(audit):
    legacy = read(HERE.parents[1] / "x86-legacy/paired-inputs.csv")
    streams = {r["stream"]: (int(r["stream"][-2:]), int(r["instructions"]), int(r["varcha_checksum"]))
               for r in legacy}
    # The field loop sums end XOR code. The packed loop also adds availability.
    streams.update((s, (64, n, digest - n)) for s, (n, digest) in audit.items())
    data = read(HERE / "samples.csv")
    groups = defaultdict(list)
    total = 0
    lanes = (("decode", "before"), ("decode", "after"), ("retained", "before"), ("retained", "after"))
    for row in data:
        stream, stage, revision = row["stream"], row["stage"], row["revision"]
        mode, n, digest = streams[stream]
        passes = (131072 + n - 1) // n
        group = groups[stream, stage, revision]
        slot = (lanes.index((stage, revision)) - len(group) - 1) % 4
        if (int(row["mode"]) != mode or int(row["count"]) != n or int(row["checksum"]) != digest
                or int(row["passes"]) != passes or int(row["round"]) != len(group)
                or int(row["slot"]) != slot or int(row["elapsed_ns"]) <= 0):
            raise ValueError(f"{stream} field sample {row}")
        group.append(int(row["elapsed_ns"]) / (passes * n))
        total += passes * n
    expected = []
    for stream, (mode, _, _) in streams.items():
        for stage in ("decode", "retained"):
            sides = [groups[stream, stage, k] for k in ("before", "after")]
            if any(len(side) != 16 for side in sides):
                raise ValueError(f"{stream} {stage} missing or extra samples")
            a, b = map(median, sides)
            expected.append(dict(stream=stream, mode=str(mode), stage=stage, before=f"{a:.2f}",
                                 after=f"{b:.2f}", change_percent=f"{100 * (b/a - 1):.1f}"))
    if expected != read(HERE / "medians.csv"):
        raise ValueError("field median table")
    print(f"fields, {len(data)} samples, {total} instructions verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    studies = parser.add_mutually_exclusive_group()
    studies.add_argument("--primary", action="store_true", help="check the primary and fallback study")
    studies.add_argument("--fast-vector", action="store_true", help="check the vector prefix study")
    studies.add_argument("--fields", action="store_true", help="check the physical field study")
    args = parser.parse_args()
    if args.primary:
        HERE = HERE.parent / "primary"
        CONTROL.update(replay=(481, 25968657709), supplemental=(213, 3366230168))
    frozen = {row["stream"]: row for row in read(HERE.parents[1] / "zydis/windows/checks.csv")}
    audit = {s: (int(frozen[s]["instructions"]), int(frozen[s]["instructions"]) + int(frozen[s]["varcha_sum"]))
             for s in STREAMS}
    if args.fast_vector or args.fields:
        HERE = HERE.parent / ("fields" if args.fields else "fast-vector")
        audit.update(cpp256=(49656, 109749516479), cpp512=(48669, 82025406978))
    check_pairs("packed", audit)
    if args.fields:
        check_fields(audit)
    else:
        check_pairs("profiles", audit, profiles=True)
        if not args.fast_vector:
            check_pairs("controls-paired", CONTROL)
        check_references(audit)
