"""Exercise or time public x86 SDK scans, using only local compiler and corpus files."""
from argparse import ArgumentParser
import csv
from hashlib import sha256
import os
from pathlib import Path
import platform
from statistics import median
import subprocess as sp

HERE = Path(__file__).resolve().parent
JOBS = ("C_scan", "C_fields", "C_full", "CPP_scan", "CPP_fields", "CPP_full")
ROUNDS = 12
MINIMUM = 65536


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def write(path, fields, rows):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(fields)
        writer.writerows(rows)


def streams():
    for item in read(HERE.parent.parent / "x86-legacy/paired-inputs.csv"):
        key = item["stream"]
        yield key, key[-2:], item, item["sha256"], item["fixture_widths_sha256"]
    for item in read(HERE.parent / "fast-vector/inputs.csv"):
        yield item["stream"], "64", item, item["code_sha256"], item["widths_sha256"]


def measure(args, out):
    if not args.sdk or not args.legacy or not args.amd64:
        raise ValueError("supply --sdk, --legacy and --amd64")
    sdk = args.sdk.resolve(strict=True)
    inputs = []
    for key, mode, item, code_hash, widths_hash in streams():
        base = (args.amd64 if mode == "64" else args.legacy).resolve(strict=True)
        path = base / (key + ".bin")
        require(path.stat().st_size == int(item["bytes"]) and digest(path) == code_hash, key)
        widths = path.with_suffix(".widths")
        if widths_hash:
            require(digest(widths) == widths_hash, widths)
        inputs += [key, mode, path, widths if widths_hash else "-", item["instructions"]]
    out.mkdir(parents=True, exist_ok=False)
    exe = out / "measure.exe"
    src = HERE / "measure.cpp"
    dll = sdk / "bin/varcha.dll"
    implib = sdk / "lib/varcha.dll.lib"
    flags = ["-O3", "-std=c++17", "-Wall", "-Wextra", "-Werror"]
    sp.run([args.compiler, *flags, "-I" + str(sdk / "include"), src, implib, "-o", exe], check=True)
    env = dict(os.environ, PATH=str(dll.parent) + os.pathsep + os.environ["PATH"])
    meta = {f.name: digest(f) for f in (dll, implib, src, exe, sdk / "include/varcha.h",
                                        sdk / "include/varcha.hpp")}
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as cpu:
        meta["cpu"] = winreg.QueryValueEx(cpu, "ProcessorNameString")[0].strip()
    meta["os"] = platform.platform()
    meta["compiler"] = sp.check_output([args.compiler, "--version"], text=True).splitlines()[0]
    meta["flags"] = " ".join(flags)
    meta["rustc"] = sp.check_output(["rustc", "-V"], text=True).strip()
    meta["rounds"] = str(ROUNDS if args.time else 0)
    meta["minimum"] = str(MINIMUM)
    meta["priority"] = "above normal, default affinity"
    with (out / "samples.csv").open("wb") as file:
        result = sp.run([exe, meta["rounds"], meta["minimum"], *inputs],
                        env=env, cwd=out, stdout=file, stderr=sp.PIPE,
                        creationflags=sp.ABOVE_NORMAL_PRIORITY_CLASS)
    require(result.returncode == 0, (result.returncode, result.stderr.decode()))
    meta["setup"] = result.stderr.decode().strip()
    meta["samples.csv"] = digest(out / "samples.csv")
    write(out / "manifest.csv", ["key", "value"], meta.items())
    print(meta["setup"])
    print("Preflight passed")

def check(out, save):
    meta = {r["key"]: r["value"] for r in read(out / "manifest.csv")}
    require(meta["rounds"] == str(ROUNDS) and meta["minimum"] == str(MINIMUM), "method")
    for path in (out / "samples.csv", HERE / "measure.cpp"):
        normalized = path.read_bytes().replace(b"\r\n", b"\n")
        require(meta[path.name] in (digest(path), sha256(normalized).hexdigest()), path.name)
    rows = iter(read(out / "samples.csv"))
    medians = []
    for key, mode, item, _, _ in streams():
        n = int(item["instructions"])
        passes = (MINIMUM + n - 1) // n
        values = {job: [] for job in JOBS}
        base, spans = set(), set()
        for r in range(ROUNDS):
            for slot in range(len(JOBS)):
                sample = next(rows)
                job = JOBS[(slot + r) % len(JOBS)]
                require([sample[x] for x in ("stream", "mode", "path", "bytes", "records")] ==
                        [key, mode, job, item["bytes"], item["instructions"]], sample)
                require([int(sample[x]) for x in ("round", "slot", "passes")] ==
                        [r, slot, passes], sample)
                ns = int(sample["ns"])
                require(ns > 0, sample)
                values[job].append(ns / (passes * n))
                base.add(int(sample["summary"]))
                if job.endswith("_scan"):
                    require(sample["fields"] == "0", sample)
                else:
                    spans.add(int(sample["fields"]))
        require(len(base) == len(spans) == 1 and 0 not in spans, (key, base, spans))
        for api in ("C", "CPP"):
            scan, fields, full = (values[api + "_" + s] for s in ("scan", "fields", "full"))
            ratios = [a / b for a, b in zip(full, fields)]
            costs = [a / b for a, b in zip(fields, scan)]
            overhead = [100 * median(cpp / c - 1 for cpp, c in zip(
                values[api + "_" + job], values["C_" + job])) for job in ("scan", "fields", "full")]
            medians.append([key, mode, api, n] + [f"{v:.2f}" for v in (
                median(scan), median(fields), median(full), median(ratios),
                min(ratios), max(ratios), median(costs), *overhead)])
    require(next(rows, None) is None, "additional samples")
    header = ["stream", "mode", "api", "records", "scan_ns", "fields_ns", "full_ns",
              "paired_full_over_fields", "min_ratio", "max_ratio", "paired_fields_over_scan",
              "scan_vs_c_pct", "fields_vs_c_pct", "full_vs_c_pct"]
    table = out / "medians.csv"
    if save:
        write(table, header, medians)
    require(read(table) == [dict(zip(header, map(str, row))) for row in medians], "medians")
    print(f"Checked {len(medians)*ROUNDS*3} measurements")

def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--compiler", default="clang++")
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--amd64", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--time", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    out = args.out.resolve()
    if not args.check:
        measure(args, out)
    if args.check or args.time:
        check(out, args.time)


if __name__ == "__main__":
    main()
