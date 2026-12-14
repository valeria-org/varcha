"""Check or time public AArch64 APIs on four identical, pinned compiler streams."""
from argparse import ArgumentParser
from collections import defaultdict
import csv
from hashlib import sha256
import os
from pathlib import Path
import platform
from statistics import median
import subprocess as sp


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
JOBS = ("varcha_text", "capstone_text", "llvm_text", "varcha_record", "capstone_record",
        "varcha_batch64", "varcha_scan64")
MOVES = ("varcha_layout", "varcha_relocate")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def streams():
    return {row["stream"]: row for row in read(HERE.parent / "word/streams.csv")}


def check(directory):
    meta = {r["key"]: r["value"] for r in read(directory / "manifest.csv")}
    rounds = int(meta["rounds"])
    require(rounds in {1, 14}, "round count")
    source = streams()
    for name, row in source.items():
        require(meta[name] == row["sha256"], name)
    require(meta["samples.csv"] == digest(directory / "samples.csv"), "sample file changed")
    words = {k: int(v["instructions"]) for k, v in source.items()}
    words["four_blocks"] = 16
    expected = []
    for name, count in words.items():
        for r in range(rounds):
            if name == "four_blocks":
                order = MOVES[::1 if r % 2 == 0 else -1]
                passes = 512
            else:
                order = [JOBS[(r + j) % 7] for j in (range(7) if r < 7 else reversed(range(7)))]
                passes = (90000 + count - 1) // count
            for job in order:
                expected.append((name, job, r, count, 1 if rounds == 1 else passes))
    samples = read(directory / "samples.csv")
    times = defaultdict(list)
    sums = {}
    for row, key in zip(samples, expected, strict=True):
        stream, job, r, n, passes = key
        require((row["stream"], row["job"], int(row["round"]), int(row["instructions"]),
                 int(row["passes"])) == key, f"sample order/count {key}")
        checksum = int(row["checksum"])
        group = "forms" if job in JOBS[5:] + ("varcha_record",) else "layout" if job in MOVES else job
        require(sums.setdefault((stream, group), checksum) == checksum, f"changed output {key}")
        h = 0xcbf29ce484222325
        for _ in range(passes):
            h = ((h ^ checksum) * 0x100000001b3) & 0xffffffffffffffff
        require(h == int(row["aggregate"]) and int(row["ns"]) > 0, f"sample checksum {key}")
        times[stream, job].append(int(row["ns"]) / (passes * n))
    print(len(samples), "samples,", sum(words.values()) - 16, "compiler words,", rounds, "round(s)")
    for (stream, job), values in times.items():
        print(f"{stream:11} {job:17} {median(values):7.2f} ns [{min(values):.2f},{max(values):.2f}]")

    # Ratios use the two samples from the same rotation, before taking a median.
    for name in words:
        pairs = (("varcha_relocate", "varcha_layout"),) if name == "four_blocks" else (
            ("varcha_text", "llvm_text"), ("varcha_text", "capstone_text"),
            ("varcha_record", "capstone_record"), ("varcha_batch64", "varcha_record"))
        for left, right in pairs:
            ratios = [a / b for a, b in zip(times[name, left], times[name, right], strict=True)]
            print(f"{name:11} {left}/{right} {median(ratios):.3f}x")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--check", action="store_true", help="verify saved results only")
    parser.add_argument("--time", action="store_true", help="collect 14 timed rounds after preflight")
    parser.add_argument("--streams", type=Path)
    parser.add_argument("--capstone", type=Path, help="Capstone 5 directory with lib and include")
    parser.add_argument("--llvm", type=Path, default=Path("C:/LLVM21"))
    parser.add_argument("--sdk", type=Path, default=ROOT / "dist/varcha-x64-windows-msvc")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.check:
        check(out)
        return
    if not args.capstone or not args.streams:
        parser.error("provide --capstone and --streams")
    corpus = args.streams.resolve(strict=True)
    inputs = []
    manifest = {}
    for name, row in streams().items():
        path = corpus / (name + ".bin")
        manifest[name] = digest(path)
        require(manifest[name] == row["sha256"] and path.stat().st_size == int(row["bytes"]),
                f"wrong corpus for {name}")
        inputs.append(path)
    llvm, cap, va = (p.resolve(strict=True) for p in (args.llvm, args.capstone, args.sdk))
    out.mkdir(parents=True, exist_ok=False)
    exe = out / "measure.exe"
    implib = out / "capstone.lib"
    compiler = llvm / "bin/clang++.exe"
    sp.run([llvm / "bin/llvm-lib.exe", "/def:" + str(HERE / "capstone.def"),
            "/machine:x64", "/out:" + str(implib)], check=True)
    sp.run([compiler, "-O3", "-std=c++17", "-Wall", "-Wextra", "-Werror",
            "-I", va / "include", "-isystem", cap / "include", "-isystem", llvm / "include",
            HERE / "main.cpp", implib, llvm / "lib/LLVM-C.lib", va / "lib/varcha.dll.lib",
            "-o", exe], check=True)
    libs = [va / "bin/varcha.dll", llvm / "bin/LLVM-C.dll", cap / "lib/capstone.dll"]
    for path in [*libs, exe, HERE / "main.cpp", HERE / "capstone.def", Path(__file__),
                 va / "include/varcha.h", cap / "include/capstone/capstone.h"]:
        manifest[path.name] = digest(path)
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as cpu:
        manifest["cpu"] = winreg.QueryValueEx(cpu, "ProcessorNameString")[0].strip()
    manifest["os"] = platform.platform()
    manifest["compiler"] = sp.check_output([compiler, "--version"], text=True).splitlines()[0]
    manifest["rustc"] = sp.check_output(["rustc", "-V"], text=True).strip()
    rounds = 14 if args.time else 1
    manifest["rounds"] = str(rounds)
    env = dict(os.environ, PATH=os.pathsep.join([str(p.parent) for p in libs] + [os.environ["PATH"]]))
    with (out / "samples.csv").open("wb") as file:
        result = sp.run([exe, str(rounds), *inputs], cwd=out, env=env, stdout=file, stderr=sp.PIPE)
    if result.returncode:
        raise RuntimeError(f"comparison failed ({result.returncode}) {result.stderr.decode()}")
    manifest["setup"] = " ".join(result.stderr.decode().split())
    manifest["samples.csv"] = digest(out / "samples.csv")
    with (out / "manifest.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(("key", "value"))
        writer.writerows(manifest.items())
    check(out)


if __name__ == "__main__":
    main()
