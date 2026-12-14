"""Report recorded seek samples or run the same harness on two source trees."""
import argparse
import csv
import json
from pathlib import Path
import statistics
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REVS = ("expanded", "summary")


def build(src, out, rev):
    target = out / rev
    records = subprocess.check_output([
        "cargo", "build", "--frozen", "--release", "--message-format=json",
        "--target-dir", target, "-p", "varcha-c",
    ], cwd=src)
    libs = {row["target"]["name"]: Path(f) for row in map(json.loads, records.splitlines())
            if row["reason"] == "compiler-artifact" for f in row["filenames"] if f.endswith(".rlib")}
    exe = out / (rev + ".exe")
    subprocess.run(["rustc", "--edition", "2024", "-C", "opt-level=3",
                    "--extern", f"varcha={libs['varcha']}",
                    *(f"-Ldependency={d}" for d in sorted({p.parent for p in libs.values()})),
                    HERE / "bench.rs", f"--emit=asm={out / (rev + '.s')},link={exe}"],
                   cwd=src, check=True)
    return exe


def report(path):
    samples = {(name, rev): [] for name in ("amd64", "a64") for rev in REVS}
    sizes = set()
    with path.open(newline="") as stream:
        for index, row in enumerate(csv.DictReader(stream)):
            rnd, sub = divmod(index, 4)
            slot, isa = divmod(sub, 2)
            rev = REVS[slot ^ (rnd & 1)]
            if (int(row["round"]), int(row["slot"]), row["revision"], row["target"]) != (
                    rnd, slot, rev, ("amd64", "a64")[isa]):
                raise ValueError(f"unpaired sample {row}")
            if int(row["passes"]) != 256 or int(row["elapsed_ns"]) <= 0:
                raise ValueError(f"invalid sample {row}")
            samples[row["target"], rev].append(int(row["elapsed_ns"]) / (256 * 1024))
            sizes.add(int(row["decoder_bytes"]))
    for (name, rev), group in samples.items():
        if len(group) != 16:
            raise ValueError(f"expected sixteen {name} {rev} runs")
        print(name, rev, *(round(f(group), 3) for f in (min, statistics.median, max)))
    print("decoder sizes", sorted(sizes))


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
                subprocess.run([exe, "32"], check=True, capture_output=True)
            with args.csv.open("w", newline="") as stream:
                writer = csv.writer(stream, lineterminator="\n")
                writer.writerow(("revision", "round", "slot", "target", "passes",
                                 "elapsed_ns", "decoder_bytes"))
                for rnd in range(16):
                    for slot, rev in enumerate(REVS[::1 - 2 * (rnd % 2)]):
                        rows = subprocess.check_output([bins[rev], "256"], text=True).splitlines()
                        for row in rows:
                            writer.writerow((rev, rnd, slot, *row.split(",")))
    report(args.csv)


if __name__ == "__main__":
    main()
