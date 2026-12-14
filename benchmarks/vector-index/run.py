"""Pair cold and warm lookup samples on two Windows x64 release DLLs."""
from argparse import ArgumentParser
import csv
from hashlib import sha256
from pathlib import Path
from shutil import copyfile
from statistics import median
from subprocess import check_output, run
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent


def check(args):
    with TemporaryDirectory(prefix="varcha-lookup-") as directory:
        out = Path(directory)
        probe = out / "probe.exe"
        run([args.compiler, "-O3", "-std=c++17", "-Wall", "-Wextra", "-Werror",
             "-I", HERE.parents[1] / "bindings/c/include", HERE / "latency.cpp",
             args.after / "varcha.dll.lib", "-o", probe], check=True)
        for label in ("before", "after"):
            folder = out / label
            folder.mkdir()
            dll = getattr(args, label) / "varcha.dll"
            print(label, len(dll.read_bytes()), sha256(dll.read_bytes()).hexdigest())
            copyfile(dll, folder / dll.name)
            copyfile(probe, folder / probe.name)
        rows = []
        for stage in ("lookup", "select", "alias", "miss"):
            codes = set()
            pairs = {"before": [], "after": []}
            for repeat in range(args.samples):
                for label in list(pairs)[::1 if repeat % 2 == 0 else -1]:
                    binary = out / label / probe.name
                    result = check_output([binary, stage, str(args.rounds)], text=True)
                    first, warm, code = map(int, result.strip().split(","))
                    codes.add(code)
                    rows.append((stage, repeat, label, first, warm, args.rounds, code))
                    pairs[label].append((first, warm / args.rounds))
            if len(codes) != 1:
                raise ValueError(f"{stage} changed result {codes}")
            for label, samples in pairs.items():
                cold, warm = zip(*samples)
                print(f"{stage:6} {label:6} first {median(cold):12.0f} ns"
                      f"  warm {median(warm):11.1f} ns")
        with args.output.open("w", encoding="utf-8", newline="") as file:
            table = csv.writer(file, lineterminator="\n")
            table.writerow(["stage", "sample", "revision", "first_ns", "warm_total_ns",
                            "warm_rounds", "result"])
            table.writerows(rows)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, help="directory with the earlier varcha.dll")
    parser.add_argument("after", type=Path, help="directory with varcha.dll and its import library")
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="clang++")
    parser.add_argument("--rounds", default=48, type=int)
    parser.add_argument("--samples", default=10, type=int)
    args = parser.parse_args()
    if args.rounds < 1 or args.samples < 1:
        parser.error("sample and round counts must be positive")
    check(args)
