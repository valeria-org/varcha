"""Build the same stage harness against two source trees and compare ABBA samples."""
import argparse
import csv
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess

HERE = Path(__file__).resolve().parent
EXE = ".exe" if os.name == "nt" else ""
SAME_WALK = {"raw", "full", "reused", "summary", "scan", "compact", "compact_scan",
             "va_step", "va_batch1", "va_batch64", "va_scan1", "va_scan64"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def write(path, fields, rows):
    with path.open("w", newline="", encoding="utf-8") as file:
        w = csv.DictWriter(file, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def identity(base):
    files = [base / "Cargo.toml", base / "Cargo.lock"]
    for folder in ["crates", "backends", "bindings/c"]:
        files.extend(p for p in (base / folder).rglob("*")
                     if p.suffix in {".rs", ".h", ".toml"} and "target" not in p.relative_to(base).parts)
    lines = [f"{digest(p)}  {p.relative_to(base).as_posix()}\n" for p in sorted(files)]
    return sha256("".join(lines).encode()).hexdigest()


def corpus_id(folder):
    result = {}
    for key in ["mixed", "backend", "cpp"]:
        data, lengths = (folder / f"{key}.{ext}" for ext in ["bin", "widths"])
        if key == "cpp" and not data.exists() and not lengths.exists():
            continue
        widths = lengths.read_bytes()
        require(widths and sum(widths) == data.stat().st_size and min(widths) >= 1 and
                max(widths) <= 15, f"invalid widths in {lengths}")
        result[data.name] = digest(data)
        result[lengths.name] = digest(lengths)
    return result


def build(base, work, compact, native):
    # The companion workspace is detached, so no change to either tree or lockfile.
    work.mkdir(parents=True)
    shutil.copytree(HERE / "src", work / "src")
    shutil.copyfile(HERE / "Cargo.lock", work / "Cargo.lock")
    manifest = (HERE / "Cargo.toml").read_text(encoding="utf-8")
    manifest = manifest.replace('"../../crates/disasm"', json.dumps((base/"crates/disasm").as_posix()))
    (work / "Cargo.toml").write_text(manifest, encoding="utf-8")
    cmd = ["cargo", "build", "--release", "--frozen", "--target-dir", work / "target"]
    subprocess.run(cmd + (["--features", "compact"] if compact else []), cwd=work, check=True)
    result = {"rust": work / "target/release" / ("varcha-stages" + EXE)}
    if native:
        require(os.name == "nt", "--native currently expects an x64 MSVC target")
        subprocess.run(["cargo", "build", "--release", "--frozen", "--target-dir", work / "c",
                        "-p", "varcha-c"], cwd=base, check=True)
        dst = work / "c/release"
        result["native"] = dst / "native.exe"
        subprocess.run([native, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O3",
                        "-I", base / "bindings/c/include", HERE / "native.cpp", dst / "varcha.dll.lib",
                        "-o", result["native"]], cwd=work, check=True)
    return result


def validate(samples, rounds):
    seen = {}
    groups = defaultdict(list)
    for row in samples:
        stage = row["stage"]
        stream = (row["stream"], row["profile"])
        value = row["checksum"]
        sizes = tuple(row[name] for name in ["fnv64", "bytes", "units", "available", "passes", "total"])
        require(sizes == seen.setdefault(stream, sizes), f"workload mismatch {stream}")
        key = (*stream, "walk" if stage in SAME_WALK else stage.removeprefix("compact_"))
        require(value == seen.setdefault(key, value), f"checksum mismatch {key}")
        require(int(row["total"]) == int(row["passes"]) * int(row["units"]), "bad denominator")
        require(int(row["round"]) in range(rounds), "bad round")
        require(int(row["elapsed_ns"]) > 0, "increase --target for this host timer")
        groups[(*stream, stage, row["revision"])].append(row)
    for key, rows in groups.items():
        trial_round = {(r["trial"], r["round"]) for r in rows}
        require(len(trial_round) == len(rows) == rounds * 2, f"missing or duplicate samples {key}")
        peer = (*key[:3], "after" if key[-1] == "before" else "before")
        require(peer in groups or key[2].startswith("compact") or key[2] == "expand",
                f"unpaired stage {key}")
    require(groups, "no samples")
    return groups


def summarize(groups):
    def median(rows, field):
        if not rows or any(not row[field] for row in rows):
            return ""
        return round(statistics.median(int(r[field]) / int(r["total"]) for r in rows), 4)

    for stream, profile, stage in sorted({k[:3] for k in groups}):
        key = (stream, profile, stage)
        a, b = [groups.get((*key, revision)) for revision in ["before", "after"]]
        before, after = [median(rows, "elapsed_ns") for rows in [a, b]]
        yield dict(stream=stream, profile=profile, stage=stage, before_ns=before, after_ns=after,
                   ratio=round(after / before, 4) if before and after else "",
                   before_cycles=median(a, "thread_cycles"), after_cycles=median(b, "thread_cycles"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, default=HERE.parents[1])
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--native", type=Path, help="path to clang++.exe for Windows C ABI timings")
    parser.add_argument("--rounds", type=int, default=5, help="rounds per process, two processes per build")
    parser.add_argument("--target", type=int, default=60000, help="minimum units per sample")
    parser.add_argument("--baseline-compact", action="store_true", help="baseline has the compact API")
    parser.add_argument("--mode", choices=["all", "decode", "basic"], default="all")
    args = parser.parse_args()
    require(args.rounds > 0 and args.target > 0, "positive rounds and target required")
    before = args.baseline.resolve(strict=True)
    after = args.candidate.resolve(strict=True)
    corpus = args.corpus.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    native = args.native.resolve(strict=True) if args.native else None
    ids = corpus_id(corpus)
    meta = dict(ids, mode=args.mode, rounds=args.rounds, target=args.target,
                baseline_compact=args.baseline_compact, platform=platform.platform(),
                cpu=platform.processor(), rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                rustflags=os.getenv("RUSTFLAGS", ""), before=identity(before), after=identity(after))
    if native:
        meta["cxx"] = subprocess.check_output([native, "--version"], text=True).splitlines()[0]
    builds = {"before": build(before, out / "before", args.baseline_compact, native),
              "after": build(after, out / "after", True, native)}
    require(identity(before) == meta["before"] and identity(after) == meta["after"],
            "source changed during build, freeze both inputs")
    commands = {}
    for revision, programs in builds.items():
        for kind, exe in programs.items():
            meta[f"{revision}_{kind}"] = digest(exe)
            if kind == "native":
                meta[f"{revision}_dll"] = digest(exe.with_name("varcha.dll"))
            extra = [args.mode] if kind == "rust" else []
            # A zero-round pass still exercises every case and checks the results.
            trial = subprocess.run([exe, corpus, "0", "1", *extra], check=True,
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for i, line in enumerate(trial.stderr.splitlines()):
                meta[f"{revision}_{kind}_{i}"] = line
            commands[revision, kind] = [exe, corpus, str(args.rounds), str(args.target), *extra]
    meta["start_utc"] = datetime.now(timezone.utc).isoformat()
    samples = []
    for trial, revision in enumerate(["before", "after", "after", "before"]):
        for kind in builds[revision]:
            print(trial, revision, kind, flush=True)
            data = subprocess.check_output(commands[revision, kind], text=True)
            for row in csv.DictReader(io.StringIO(data)):
                samples.append(dict(trial=trial, revision=revision, kind=kind, **row))
    require(ids == corpus_id(corpus), "corpus changed during timing")
    summary = list(summarize(validate(samples, args.rounds)))
    write(out / "samples.csv", samples[0].keys(), samples)
    write(out / "summary.csv", summary[0].keys(), summary)
    write(out / "run.csv", ["key", "value"], (dict(key=k, value=v) for k, v in meta.items()))
    print(out / "summary.csv")


if __name__ == "__main__":
    main()
