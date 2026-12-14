"""Check both the rotating decode samples and the retained-instruction pass."""
from pathlib import Path
import runpy
from statistics import median

HERE = Path(__file__).resolve().parent
COMMON = runpy.run_path(HERE.parent / "fp-transfer/verify.py")


def read(name):
    return COMMON["read"](name, HERE)


def retained():
    rows = read("retained.csv")
    streams = read("streams.csv")
    if len(rows) != len(streams) * 32 * 2:
        raise ValueError("unexpected retained row count")
    pairs = (("archived", 48), ("current", 40))
    data = iter(rows)
    for stream in streams:
        name, count = stream["stream"], int(stream["instructions"])
        passes = (131072 + count - 1) // count
        check = set()
        samples = {e: ([], []) for e, _ in pairs}
        for r in range(1, 33):
            for slot in range(2):
                row = next(data)
                e, width = pairs[(r + slot) % 2]
                if (row["stream"], row["engine"]) != (name, e):
                    raise ValueError(f"rotation at {name} {r} {slot}")
                keys = "round", "slot", "passes", "count", "bytes"
                if tuple(int(row[k]) for k in keys) != (r, slot, passes, count, width):
                    raise ValueError(f"size or order at {name} {r} {slot}")
                check.add(int(row["checksum"]))
                for stage, key in zip(samples[e], ("fill_ns", "visit_ns")):
                    ns = int(row[key])
                    if ns <= 0:
                        raise ValueError(f"invalid time at {name} {r} {slot}")
                    stage.append(ns / (passes * count))
        if len(check) != 1:
            raise ValueError(f"retained checksum mismatch at {name}")
        for e, width in pairs:
            fill, visit = samples[e]
            print(f"{name} {e} {count * width} bytes, fill {median(fill):.3f}, "
                  f"visit {median(visit):.3f} ns")


if __name__ == "__main__":
    n, total, medians, paired = COMMON["check"](HERE)
    if medians != read("medians.csv") or paired != read("paired.csv"):
        raise ValueError("recorded medians differ from samples")
    print(f"{n} samples covering {total} instructions verified")
    retained()
