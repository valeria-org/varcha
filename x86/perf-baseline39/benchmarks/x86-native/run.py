"""Offline x86 comparison driver for the optional, separately built C libraries."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys


HERE = Path(__file__).resolve().parent
PINS = {
    "capstone": "022575848782a4801fd150fdbc927effcbca0864",
    "zydis": "a2278f1d254e492f6a6b39f6cb5d1f5d515659dc",
    "zydis/dependencies/zycore": "0b2432ced0884fd152b471d97ecf0258ff4d859f",
    "iced": "eb021de2c9296bd3916fbc0645de1882d766aa33",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fnv(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return f"{h:016x}"


def sources(decoder):
    # Identical record selection to benchmarks/comparison/src/main.rs.
    integer = "55 4889e5 4883ec20 31c0 488b442408 4801d8 75f5 4883c420 5d c3"
    address = (decoder / "MemoryTest64.txt").read_text(encoding="utf-8-sig")
    records = {
        "iced-x86": [bytes.fromhex(x) for x in integer.split()] * 4096,
        "iced-x86-addresses": [bytes.fromhex(line.split(",", 1)[0])
                               for line in address.splitlines() if ", Add_rm32_r32," in line],
    }
    maps = {1: "", 2: "38", 3: "3a", 5: "5", 6: "6"}
    legacy = {0x66, 0x67, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0xf0, 0xf2, 0xf3}
    for path in ["DecoderTest64.txt", "DecoderTestMisc64.txt"]:
        for line in (decoder / path).read_text(encoding="utf-8-sig").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            c = [column.strip() for column in line.split(",")]
            if c[1] == "INVALID" or "decopt=" in c[4]:
                continue
            b = bytes.fromhex(c[0])
            first = next((i for i, x in enumerate(b)
                          if x not in legacy and not 0x40 <= x <= 0x4f), len(b))
            op = b[first:]
            hint = len(op) >= 2 and op[0] == 15 and (op[1] == 13 or 0x18 <= op[1] <= 0x1f)
            if hint or {"xacquire", "xrelease"}.intersection(c[4].split()):
                records.setdefault("iced-x86-hints", []).append(b)
            if op and (op[0] == 0x9b or 0xd8 <= op[0] <= 0xdf):
                records.setdefault("iced-x86-x87", []).append(b)
            if c[1].startswith("EVEX_"):
                group = maps[b[b.index(0x62) + 1] & 7]
                records.setdefault("iced-x86-evex" + group, []).append(b)
    records["iced-x86-hints"] *= 32
    return records


def rows(path):
    with path.open(newline="", encoding="utf-8-sig") as file:
        yield from csv.DictReader(file)


def prepare(root, decoder, out):
    reference = {}
    for row in rows(root / "benchmarks/x86-release.csv"):
        key = row["stream"]
        expected = (row["source_fnv64"], int(row["source_bytes"]), int(row["source_instructions"]))
        require(reference.setdefault(key, expected) == expected, f"inconsistent source for {key}")
    records = sources(decoder)
    require(set(records) | {"rust-x86-mixed"} == set(reference) and len(reference) == 10,
            "changed source list")
    with (out / "inputs.txt").open("w", encoding="ascii") as file:
        for key, (expected, size, count) in reference.items():
            if key == "rust-x86-mixed":
                data = (root / "target/benchmarks/x86-mixed.bin").read_bytes()
                boundaries = "-"
            else:
                data = b"".join(records[key])
                require(len(records[key]) == count, f"source record count changed for {key}")
                boundaries = bytes(map(len, records[key])).hex()
            require((fnv(data), len(data)) == (expected, size), f"source changed for {key}")
            print(key, expected, count, data.hex(), boundaries, file=file)
    return reference


def verify(out, reference, mode):
    # Reconstruct the common bytes from the per-row log independently of
    # the native decoder loop, including repeated occurrences of a record.
    paths = [(task, engine) for task in ("intel", "record")
             for engine in ("varcha", "zydis", "capstone", "llvm")
             if task != "record" or engine != "llvm"]
    states = ("rejected", "unavailable", "format", "other_length")
    counts = defaultdict(Counter)
    dropped = defaultdict(set)
    unique = set()
    streams = {}
    for line in (out / "inputs.txt").read_text(encoding="ascii").splitlines():
        stream, digest, count, data, widths = line.split()
        b = bytes.fromhex(data)
        require(reference[stream] == (digest, len(b), int(count)) and digest == fnv(b), stream)
        sections = []
        if widths != "-":
            pos = 0
            for n in bytes.fromhex(widths):
                sections.append((pos, b[pos:pos+n]))
                pos += n
            require(pos == len(b) and len(sections) == int(count), stream)
        streams[stream] = (b, sections)

    for r in rows(out / "differences.csv"):
        key = (r["stream"], r["task"], r["engine"])
        index = int(r["index"])
        item = key, index
        require(item not in unique and key[1:] in paths, f"duplicate or unknown path {item}")
        unique.add(item)
        status = r["status"]
        data = bytes.fromhex(r["bytes"])
        require(streams[key[0]][1][index] == (int(r["offset"]), data) and
                len(data) == int(r["expected"]), f"incorrect difference location {item}")
        require(status in states and (status != "other_length" or
                                      0 < int(r["actual"]) < len(data)), str(item))
        counts[key][status] += 1
        dropped[key[0]].add(index)

    common = {}
    for stream, (data, sections) in streams.items():
        if not sections:
            require(stream == "rust-x86-mixed" and not dropped[stream], stream)
            common[stream] = (fnv(data), len(data), 282, "591779f125e52ccc", "591779f125e52ccc")
            continue
        kept = [b for i, (_, b) in enumerate(sections) if i not in dropped[stream]]
        data = b"".join(kept)
        common[stream] = (fnv(data), len(data), len(kept), fnv(bytes(map(len, kept))),
                          fnv(bytes(len(b) for _, b in sections)))

    expected = {(s, *p) for s in reference for p in paths}
    for r in rows(out / "preflight.csv"):
        s = r["stream"]
        key = (s, r["task"], r["engine"])
        expected.remove(key)
        require((r["source_fnv64"], int(r["source_bytes"]), int(r["source_instructions"]))
                == reference[s], s)
        require((r["common_fnv64"], int(r["common_bytes"]), int(r["common_instructions"]),
                 r["common_boundaries"], r["boundary_fnv64"]) == common[s], s)
        require(all(counts[key][state] == int(r[state]) for state in states)
                and int(r["accepted"]) + sum(counts[key].values()) == reference[s][2], str(key))
    require(not expected, "missing preflight rows")

    rounds = {"check": 0, "smoke": 1, "time": 14}[mode]
    expected = {(s, *p, i) for s, (_, _, count, _, _) in common.items() if count
                for p in paths for i in range(rounds)}
    checksums = {}
    for r in rows(out / "samples.csv"):
        s, p, i = r["stream"], (r["task"], r["engine"]), int(r["sample"])
        expected.remove((s, *p, i))
        digest, size, n, _, _ = common[s]
        passes = (131072+n-1)//n if mode == "time" else 1
        total = passes * n
        require(r["source_fnv64"] == reference[s][0] and digest == r["common_fnv64"]
                and int(r["instructions"]) == total and int(r["bytes"]) == size * passes
                and int(r["passes"]) == passes and int(r["order"]) == (paths.index(p)-i) % 7
                and int(r["elapsed_ns"]) > 0 and
                abs(float(r["ns_per_instruction"]) - int(r["elapsed_ns"])/total) < 0.0001,
                f"inconsistent timing row {s} {p} {i}")
        require(checksums.setdefault((s, p), r["checksum"]) == r["checksum"], "checksum drift")
    require(not expected, "missing samples")
    print(f"Verified {len(unique)} per-path differences, {sum(c[2] for c in common.values())} "
          f"common records, {rounds * len(checksums)} {mode} samples.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE.parents[1])
    parser.add_argument("--work", type=Path, help="directory containing ext and build")
    parser.add_argument("--llvm", type=Path, default=Path("C:/LLVM21"))
    parser.add_argument("--out", type=Path, required=True, help="new result directory")
    parser.add_argument("--mode", choices=["check", "smoke", "time"], default="check")
    args = parser.parse_args()
    root = args.root.resolve()
    work = (args.work or root / "target/x86-native").resolve()
    llvm = args.llvm.resolve()
    out = args.out.resolve()
    ext = work / "ext"
    build = work / "build"
    iced = root.parent / "iced"
    decoder = iced / "src/UnitTests/Intel/Decoder"
    out.mkdir(parents=True, exist_ok=False)
    reference = prepare(root, decoder, out)
    files = [root / "target/release/varcha.dll", llvm / "bin/LLVM-C.dll",
             build / "capstone/capstone.dll", build / "zydis/Zydis.dll"]
    compile_cmd = [llvm / "bin/clang++.exe", "-O3", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-I", root / "bindings/c/include", "-isystem", ext / "capstone/include",
                   "-isystem", ext / "zydis/include", "-isystem", ext / "zydis/dependencies/zycore/include",
                   "-isystem", llvm / "include", HERE / "main.cpp", build / "capstone/capstone.lib",
                   build / "zydis/Zydis.lib", llvm / "lib/LLVM-C.lib", root / "target/release/varcha.dll.lib",
                   "-o", out / "compare.exe"]
    with (out / "manifest.csv").open("w", newline="", encoding="utf-8") as file:
        log = csv.writer(file)
        log.writerow(["key", "value"])
        log.writerow(["mode", args.mode])
        log.writerow(["os", platform.platform()])
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as cpu:
            log.writerow(["cpu", winreg.QueryValueEx(cpu, "ProcessorNameString")[0].strip()])
        log.writerow(["processor_identifier", os.getenv("PROCESSOR_IDENTIFIER", "unknown")])
        log.writerow(["rustc", subprocess.check_output(["rustc", "--version"], text=True).strip()])
        for name in ("capstone", "zydis"):
            cache = (build / name / "CMakeCache.txt").read_text(encoding="utf-8")
            for line in cache.splitlines():
                if line.startswith(("CAPSTONE_", "ZYDIS_", "ZYCORE_", "CMAKE_C_COMPILER:",
                                    "CMAKE_BUILD_TYPE:", "CMAKE_C_FLAGS_RELEASE:", "BUILD_SHARED_LIBS:")):
                    key, value = line.split("=", 1)
                    log.writerow([name + "." + key, value])
        log.writerow(["python", sys.version])
        for dep, pin in PINS.items():
            repo = iced if dep == "iced" else ext / dep
            commit = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()
            require(commit == pin, f"wrong source revision for {dep}: {commit}")
            log.writerow([dep + ".rev", commit])
        version = subprocess.check_output([compile_cmd[0], "--version"], text=True).splitlines()[0]
        log.writerow(["compiler", version])
        log.writerow(["compile_command", subprocess.list2cmdline(compile_cmd)])
        subprocess.run(compile_cmd, check=True)
        for path in files + [out / "compare.exe", out / "inputs.txt", HERE / "main.cpp", HERE / "run.py",
                             root / "bindings/c/include/varcha.h", root / "benchmarks/x86-release.csv",
                             build / "capstone/CMakeCache.txt", build / "zydis/CMakeCache.txt"]:
            log.writerow(["sha256:" + str(path), sha(path)])
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join([str(p.parent) for p in files] + [env["PATH"]])
    subprocess.run([out / "compare.exe", args.mode], cwd=out, env=env, check=True)
    verify(out, reference, args.mode)


if __name__ == "__main__":
    main()

