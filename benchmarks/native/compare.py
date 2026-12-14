"""Compare compact visitors and batches with the shared expanded visitor."""
import argparse
from collections import defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# Per-pass instruction count and expected checksum over all timed passes.
STREAMS = {
    "compiler16": (197, 4160233994189528982),
    "compiler32": (258, 3584065252726261665),
    "backend": (103117, 11103997769691175796),
    "holdout": (120891, 4383565419086393364),
    "cpp": (79790, 11766411981258732172),
    "isolated": (90536, 3208101600059296894),
    "simd": (290, 9955024398998420428),
}
METHODS = ("expanded", "typed", "native", "typed_batch", "native_batch")


def validate_inputs(x86, arm):
    with (HERE / "inputs.csv").open(newline="", encoding="utf-8") as file:
        expected = {r["file"]: (int(r["bytes"]), r["sha256"]) for r in csv.DictReader(file)}

    def check(path):
        data = path.read_bytes()
        if path.name == "bench.rs":
            data = data.replace(b"\r\n", b"\n")
        if (len(data), sha256(data).hexdigest()) != expected[path.name]:
            raise ValueError(f"input differs from the measured revision: {path}")
        return data

    check(HERE / "bench.rs")
    for name in STREAMS:
        root = arm if name in ("isolated", "simd") else x86
        data = check(root / f"{name}.bin")
        if name in ("backend", "holdout", "cpp"):
            widths = check(root / f"{name}.widths")
            if len(widths) != STREAMS[name][0] or sum(widths) != len(data):
                raise ValueError(f"incorrect instruction widths for {name}")


def build(out):
    records = subprocess.check_output([
        "cargo", "build", "--release", "--frozen", "--message-format=json",
        "--target-dir", out / "out", "-p", "varcha", "--features", "all",
    ], cwd=ROOT)
    libs = {row["target"]["name"]: Path(f) for row in map(json.loads, records.splitlines())
            if row["reason"] == "compiler-artifact" for f in row["filenames"] if f.endswith(".rlib")}
    exe = out / "native.exe"
    subprocess.run(["rustc", "-O", "--edition", "2024",
                    "--extern", f"varcha={libs['varcha']}",
                    *(f"-Ldependency={d}" for d in sorted({p.parent for p in libs.values()})),
                    HERE / "bench.rs", f"--emit=asm={out / 'bench.s'},link={exe}"],
                   cwd=ROOT, check=True)
    return exe


def report(path):
    with path.open(newline="") as src:
        rows = list(csv.DictReader(src))
    if len(rows) != len(STREAMS) * 20 * len(METHODS):
        raise ValueError("unexpected sample count")
    items = iter(rows)
    for name in STREAMS:
        samples = defaultdict(list)
        for r in range(1, 21):
            for slot in range(len(METHODS)):
                method = METHODS[(r + slot) % len(METHODS)]
                row = next(items)
                if (row["stream"], int(row["round"]), int(row["slot"]), row["method"]) != (
                        name, r, slot, method):
                    raise ValueError(f"rotation error at {row}")
                count, passes, ns = (int(row[k]) for k in ("count", "passes", "ns"))
                if count <= 0 or passes != (131072 + count - 1) // count or ns <= 0:
                    raise ValueError(f"invalid sample {row}")
                if (count, int(row["checksum"])) != STREAMS[name]:
                    raise ValueError(f"count or checksum changed on {name}")
                samples[method].append(ns / (count * passes))
        print(name, count, *(f"{m}={median(samples[m]):.2f}" for m in METHODS))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--streams", nargs=2, type=Path, metavar=("X86", "ARM"))
    parser.add_argument("--csv", type=Path)
    args = parser.parse_args()
    if args.streams:
        if not args.csv:
            parser.error("choose --csv for new samples")
        validate_inputs(*args.streams)
        with tempfile.TemporaryDirectory() as tmp:
            exe = build(Path(tmp))
            data = subprocess.check_output([exe, *args.streams, "20"])
            args.csv.write_bytes(data)
    report(args.csv or HERE / "samples.csv")


if __name__ == "__main__":
    main()
