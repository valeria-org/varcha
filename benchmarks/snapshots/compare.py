"""Compare a previous boxed Snapshot with the inline native Snapshot.

Use two clean local source directories with the same backends. Cargo builds
each with the same release profile into temporary directories. No download.
"""
from pathlib import Path
import argparse
import csv
import json
import statistics
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REVS = ("boxed", "inline")


def build(root, out, rev):
    target = out / rev
    records = subprocess.check_output([
        "cargo", "build", "--frozen", "--release", "--message-format=json",
        "--target-dir", target, "-p", "varcha", "--features", "targets,alloc",
    ], cwd=root)
    libs = {row["target"]["name"]: Path(f) for row in map(json.loads, records.splitlines())
            if row["reason"] == "compiler-artifact" for f in row["filenames"] if f.endswith(".rlib")}
    source = HERE / "bench.rs"
    flags = ["--cfg", "inline_snapshot"] if rev == "inline" else []
    exe = out / (rev + ".exe")
    subprocess.run(["rustc", "--edition", "2024", "-C", "opt-level=3",
                    "--extern", f"varcha={libs['varcha']}",
                    *(f"-Ldependency={d}" for d in sorted({p.parent for p in libs.values()})),
                    *flags, source, "-o", exe], cwd=root, check=True)
    return exe


def report(path):
    samples = {}
    seen = set()
    with path.open(newline="") as stream:
        for r in csv.DictReader(stream):
            rev = r["revision"]
            slot, rnd = int(r["slot"]), int(r["round"])
            if rev != REVS[slot ^ (rnd & 1)]:
                raise ValueError(f"unpaired sample {r}")
            family, stage = r["target"], r["stage"]
            count, n, elapsed = map(int, (r["instructions"], r["passes"], r["elapsed_ns"]))
            key = (family, stage, rev)
            if (key, rnd) in seen or count != 1024 or n != 128 or elapsed <= 0:
                raise ValueError(f"invalid sample {r}")
            seen.add((key, rnd))
            samples.setdefault(key, []).append(elapsed / (count * n))
    for name in ("amd64", "a64"):
        for stage in ("save", "restore", "decode-save-drop", "scan-save-drop"):
            revisions = REVS if stage != "scan-save-drop" else REVS[1:]
            for rev in revisions:
                values = samples.pop((name, stage, rev))
                if len(values) != 16:
                    raise ValueError(f"expected sixteen samples for {name} {stage} {rev}")
                print(name, stage, rev, round(statistics.median(values), 3))
    if samples:
        raise ValueError("unexpected rows")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--current", type=Path, default=HERE.parents[1])
    parser.add_argument("--csv", type=Path, default=HERE / "times.csv")
    args = parser.parse_args()
    if args.baseline:
        with tempfile.TemporaryDirectory() as tmp:
            bins = {rev: build(root.resolve(), Path(tmp), rev)
                    for rev, root in zip(REVS, (args.baseline, args.current), strict=True)}
            for exe in bins.values():
                subprocess.run([exe, "35"], check=True, capture_output=True)
            with args.csv.open("w", newline="") as stream:
                writer = csv.writer(stream, lineterminator="\n")
                writer.writerow(("revision", "round", "slot", "target", "stage",
                                 "instructions", "passes", "elapsed_ns", "snapshot_bytes"))
                for rnd in range(16):
                    for slot, rev in enumerate(REVS[::1 - 2 * (rnd % 2)]):
                        rows = subprocess.check_output([bins[rev], "128"], text=True).splitlines()
                        for row in rows:
                            writer.writerow((rev, rnd, slot, *row.split(",")))
    report(args.csv)


if __name__ == "__main__":
    main()
