#!/usr/bin/env python3
"""CPython 3.11/3.12 stdlib bytecode benchmark and .pyc corpus dumper.

Compiles 12 stdlib modules directly from source without executing module code,
asserts exact logical instruction count agreement between CPython's
`dis.get_instructions(code, show_caches=False)` and Varcha's `Decoder`, and
benchmarks:
  1. CPython `dis.get_instructions(code, show_caches=False)`
  2. CPython `dis._unpack_opargs(code.co_code)` (physical 2-byte word scan)
  3. Varcha Python `Decoder(profile, code.co_code)` iteration
  4. Direct `ctypes` `va_cpython_decode` batch over each code object buffer

Counting basis:
  - `logical_insns`: instructions after skipping inline `CACHE` words and
    folding `EXTENDED_ARG` (opcode 144) prefixes into the following instruction.
    This matches Varcha `PY311`/`PY312` baseline decoders 1-to-1.
  - `dis_insns`: instructions yielded by `dis.get_instructions(code,
    show_caches=False)` and `dis._unpack_opargs(code.co_code)`, which skip
    inline `CACHE` words and emit `EXTENDED_ARG` as a separate item
    (`dis_insns == logical_insns + extended_arg_count`).
  - `physical_words`: raw 2-byte wordcode slots (`len(code.co_code) // 2`),
    including `CACHE` and `EXTENDED_ARG`. All timings report `ns/logical_insn`
    so every row is divided by the same denominator, with `dis_insns` and
    `physical_words` also recorded.
"""
from __future__ import annotations

import argparse
import csv
import ctypes as C
import dis
import importlib.util
import json
import marshal
import os
from pathlib import Path
import statistics
import struct
import sys
import time
import types
from typing import Sequence

DEFAULT_LIB = "/home/claude/projects/varcha-ws/varcha/target/release/libvarcha.so"
STDLIB_MODULES: tuple[str, ...] = (
    "typing",
    "argparse",
    "dataclasses",
    "json",
    "ast",
    "inspect",
    "decimal",
    "email",
    "urllib.parse",
    "zipfile",
    "tarfile",
    "unittest",
)


def _locate_module_source(name: str) -> Path:
    """Resolve a stdlib module's `.py` source path without executing package code."""
    if "." not in name:
        spec = importlib.util.find_spec(name)
        if spec is None or not spec.origin or not spec.origin.endswith(".py"):
            raise RuntimeError(f"cannot locate source for stdlib module {name!r}")
        return Path(spec.origin)

    parts = name.split(".")
    parent_spec = importlib.util.find_spec(parts[0])
    if parent_spec is None or not parent_spec.submodule_search_locations:
        raise RuntimeError(f"cannot locate package {parts[0]!r} for {name!r}")
    base = Path(next(iter(parent_spec.submodule_search_locations)))
    for part in parts[1:-1]:
        base = base / part
    candidate = base / f"{parts[-1]}.py"
    if candidate.is_file():
        return candidate
    pkg_init = base / parts[-1] / "__init__.py"
    if pkg_init.is_file():
        return pkg_init
    raise RuntimeError(f"cannot locate source file for {name!r} under {base}")


def _collect_codes(root: types.CodeType, out: list[types.CodeType]) -> None:
    out.append(root)
    for const in root.co_consts:
        if isinstance(const, types.CodeType):
            _collect_codes(const, out)


def _compile_stdlib() -> tuple[list[tuple[str, Path, bytes, types.CodeType]], list[types.CodeType]]:
    modules: list[tuple[str, Path, bytes, types.CodeType]] = []
    codes: list[types.CodeType] = []
    for name in STDLIB_MODULES:
        origin = _locate_module_source(name)
        src = origin.read_bytes()
        code = compile(src, str(origin), "exec")
        modules.append((name, origin, src, code))
        _collect_codes(code, codes)
    return modules, codes


def _dump_corpus(
    dump_dir: Path,
    tag: str,
    modules: list[tuple[str, Path, bytes, types.CodeType]],
    codes: list[types.CodeType],
    logical_counts: list[int],
    physical_words: int,
) -> None:
    sub = dump_dir / tag
    sub.mkdir(parents=True, exist_ok=True)
    magic = importlib.util.MAGIC_NUMBER

    pyc_names: list[str] = []
    for name, _origin, src, code in modules:
        pyc_name = f"{name.replace('.', '_')}.pyc"
        pyc_path = sub / pyc_name
        # PEP 552 timestamp header: magic(4) + flags(4=0) + mtime(4=0) + size(4)
        header = magic + struct.pack("<III", 0, 0, len(src) & 0xFFFFFFFF)
        pyc_path.write_bytes(header + marshal.dumps(code))
        pyc_names.append(pyc_name)

    raw_buf = bytearray()
    entries: list[dict[str, int]] = []
    index_lines = [
        f"ver={sys.version_info[0]}.{sys.version_info[1]}",
        f"python={sys.version.split()[0]}",
        f"magic={magic.hex()}",
        f"insns={sum(logical_counts)}",
        f"words={physical_words}",
    ]
    for pyc_name in pyc_names:
        index_lines.append(f"pyc={pyc_name}")
    for code, count in zip(codes, logical_counts):
        offset = len(raw_buf)
        raw_buf.extend(code.co_code)
        entries.append({"offset": offset, "len": len(code.co_code), "insns": count})
        index_lines.append(f"code={offset} {len(code.co_code)} {count}")
    index_lines.insert(5, f"bytes={len(raw_buf)}")

    (sub / "raw.bin").write_bytes(raw_buf)
    (sub / "index.txt").write_text("\n".join(index_lines) + "\n", encoding="utf-8", newline="\n")
    manifest = {
        "python": sys.version.split()[0],
        "version": f"{sys.version_info[0]}.{sys.version_info[1]}",
        "magic": magic.hex(),
        "modules": list(STDLIB_MODULES),
        "pyc_files": pyc_names,
        "code_count": len(codes),
        "logical_insns": sum(logical_counts),
        "physical_words": physical_words,
        "raw_bytes": len(raw_buf),
        "codes": entries,
    }
    (sub / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def _load_varcha(lib_path: Path):
    os.environ["VARCHA_LIBRARY"] = str(lib_path)
    repo_root = Path(__file__).resolve().parents[2]
    py_dir = repo_root / "bindings" / "python"
    if str(py_dir) not in sys.path:
        sys.path.insert(0, str(py_dir))
    import varcha  # type: ignore
    from varcha import _abi as abi  # type: ignore

    return varcha, abi


def _bench_dis_get_instructions(codes: Sequence[types.CodeType]) -> tuple[int, int]:
    count = 0
    checksum = 0
    get_insns = dis.get_instructions
    for code in codes:
        for ins in get_insns(code, show_caches=False):
            count += 1
            checksum = (checksum + ins.opcode + ins.offset) & 0xFFFFFFFFFFFFFFFF
    return count, checksum


def _bench_dis_unpack_opargs(raw_codes: Sequence[bytes]) -> tuple[int, int]:
    words = 0
    checksum = 0
    unpack = dis._unpack_opargs  # type: ignore[attr-defined]
    for buf in raw_codes:
        for off, op, arg in unpack(buf):
            words += 1
            checksum = (checksum + op + off + (arg or 0)) & 0xFFFFFFFFFFFFFFFF
    return words, checksum


def _bench_varcha_decoder(varcha, profile, raw_codes: Sequence[bytes]) -> tuple[int, int]:
    count = 0
    checksum = 0
    dec_cls = varcha.Decoder
    for buf in raw_codes:
        dec = dec_cls(profile, buf)
        for ins in dec:
            count += 1
            checksum = (checksum + ins.code + ins.origin.ip) & 0xFFFFFFFFFFFFFFFF
    return count, checksum


def _bench_ctypes_batch(
    va_cpython_decode,
    profile_raw,
    c_bufs: Sequence[tuple[C.Array, int]],
    cursor,
    out_arr,
    stride: int,
    cap: int,
    written,
    needed,
) -> tuple[int, int]:
    count = 0
    checksum = 0
    byref = C.byref
    addressof = C.addressof
    void_p = C.c_void_p
    for buf, length in c_bufs:
        if length == 0:
            continue
        cursor.ip = 0
        cursor.a = 0
        cursor.b = 0
        cursor.position = 0
        base = addressof(buf)
        while cursor.position < length:
            pos = cursor.position
            rc = va_cpython_decode(
                profile_raw,
                void_p(base + pos),
                length - pos,
                1,
                byref(cursor),
                out_arr,
                stride,
                cap,
                byref(written),
                byref(needed),
            )
            if rc not in (0, 8, 16):  # VA_OK=0, VA_CAPACITY=8, VA_END=16
                raise RuntimeError(f"va_cpython_decode failed with status {rc}")
            w = written.value
            count += w
            checksum = (checksum + w + cursor.position) & 0xFFFFFFFFFFFFFFFF
            if w == 0:
                break
    return count, checksum


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rounds", type=int, default=11, help="Timed rounds per engine (default: 11)")
    p.add_argument("--check", action="store_true", help="Preflight plus 1 smoke round")
    p.add_argument("--csv", type=Path, default=None, help="Output CSV path for sample rows")
    p.add_argument(
        "--library",
        type=Path,
        default=Path(DEFAULT_LIB),
        help=f"Path to libvarcha.so (default: {DEFAULT_LIB})",
    )
    p.add_argument(
        "--dump-dir",
        type=Path,
        default=None,
        help="Write concatenated raw.bin, per-module .pyc, index.txt, and manifest.json here",
    )
    return p.parse_args()


def main() -> int:
    args = _parse_args()
    ver = sys.version_info[:2]
    if ver not in ((3, 11), (3, 12)):
        print(f"error: requires CPython 3.11 or 3.12, got {sys.version.split()[0]}", file=sys.stderr)
        return 2
    tag = f"py{ver[0]}{ver[1]}"
    mode = 311 if ver == (3, 11) else 312
    rounds = 1 if args.check else max(1, args.rounds)

    modules, codes = _compile_stdlib()
    raw_codes = [c.co_code for c in codes]
    physical_words = sum(len(b) // 2 for b in raw_codes)
    total_bytes = sum(len(b) for b in raw_codes)

    varcha, abi = _load_varcha(args.library)
    profile = varcha.Profile(varcha.Target.CPYTHON, mode)
    profile.validate()

    # Exact C ABI batch setup
    va_cpython_decode = abi.lib().va_cpython_decode
    profile_raw = profile._raw()
    stride = C.sizeof(abi.CpythonInst)
    cap = 1024
    out_arr = (abi.CpythonInst * cap)()
    cursor = abi.Cursor()
    written = abi.Size()
    needed = abi.Size()
    c_bufs = [(C.create_string_buffer(b, len(b)), len(b)) for b in raw_codes]

    # Preflight: assert 0 logical instruction mismatches across all code objects
    # (dis.get_instructions emits EXTENDED_ARG=144 separately, whereas Varcha
    # folds EXTENDED_ARG prefixes into the owning logical instruction).
    logical_counts: list[int] = []
    total_ext_args = 0
    total_dis_insns = 0
    mismatches = 0
    for code in codes:
        dis_all = list(dis.get_instructions(code, show_caches=False))
        total_dis_insns += len(dis_all)
        dis_list = [di for di in dis_all if di.opcode != dis.EXTENDED_ARG]
        total_ext_args += len(dis_all) - len(dis_list)
        va_list = list(varcha.Decoder(profile, code.co_code))
        if len(dis_list) != len(va_list):
            mismatches += 1
            if mismatches <= 10:
                print(
                    f"MISMATCH {code.co_filename}:{code.co_firstlineno} {code.co_qualname}: "
                    f"dis_logical={len(dis_list)} varcha={len(va_list)}",
                    file=sys.stderr,
                )
        for idx, (di, vi) in enumerate(zip(dis_list, va_list)):
            if di.offset != vi.origin.ip + vi.opcode_offset or di.opcode != vi.code:
                mismatches += 1
                if mismatches <= 10:
                    print(
                        f"STEP MISMATCH {code.co_qualname}[{idx}]: "
                        f"dis=({di.offset}, {di.opcode}) "
                        f"varcha=({vi.origin.ip + vi.opcode_offset}, {vi.code})",
                        file=sys.stderr,
                    )
                break
        logical_counts.append(len(dis_list))

    total_logical = sum(logical_counts)
    assert mismatches == 0, f"preflight failed with {mismatches} mismatches"

    ct_count, _ = _bench_ctypes_batch(
        va_cpython_decode, profile_raw, c_bufs, cursor, out_arr, stride, cap, written, needed
    )
    assert ct_count == total_logical, (
        f"ctypes batch count mismatch: got {ct_count}, expected {total_logical}"
    )

    if args.dump_dir is not None:
        _dump_corpus(args.dump_dir, tag, modules, codes, logical_counts, physical_words)

    print(
        f"CPython {sys.version.split()[0]} ({tag}): {len(modules)} stdlib modules, "
        f"{len(codes)} code objects, {total_bytes} bytes, "
        f"{total_logical} logical insns ({total_ext_args} EXTENDED_ARG, "
        f"{total_dis_insns} dis items, {physical_words} physical words), "
        f"0 mismatches (dis vs varcha.Decoder vs va_cpython_decode)"
    )

    engines = [
        ("dis.get_instructions", lambda: _bench_dis_get_instructions(codes)),
        ("dis._unpack_opargs", lambda: _bench_dis_unpack_opargs(raw_codes)),
        ("varcha.Decoder", lambda: _bench_varcha_decoder(varcha, profile, raw_codes)),
        (
            "ctypes va_cpython_decode",
            lambda: _bench_ctypes_batch(
                va_cpython_decode,
                profile_raw,
                c_bufs,
                cursor,
                out_arr,
                stride,
                cap,
                written,
                needed,
            ),
        ),
    ]

    # One untimed warm-up rotation
    for _name, fn in engines:
        _cnt, _chk = fn()

    samples: list[tuple[str, int, str, int, int, int, int, int]] = []
    expected_counts = {
        "dis.get_instructions": total_dis_insns,
        "dis._unpack_opargs": total_dis_insns,
        "varcha.Decoder": total_logical,
        "ctypes va_cpython_decode": total_logical,
    }
    first_checksums: dict[str, int] = {}
    timings: dict[str, list[float]] = {name: [] for name, _ in engines}

    for r in range(rounds):
        order = list(range(len(engines)))
        if r % 2 == 1:
            order.reverse()
        rot = (r // 2) % len(engines)
        order = order[rot:] + order[:rot]
        for idx in order:
            name, fn = engines[idx]
            t0 = time.perf_counter_ns()
            cnt, chk = fn()
            elapsed = time.perf_counter_ns() - t0
            assert cnt == expected_counts[name], f"{name}: got {cnt}, expected {expected_counts[name]}"
            if name not in first_checksums:
                first_checksums[name] = chk
            else:
                assert chk == first_checksums[name], f"{name}: checksum drift"
            ns_per_insn = elapsed / total_logical
            timings[name].append(ns_per_insn)
            samples.append((tag, r, name, total_logical, total_dis_insns, physical_words, elapsed, chk))

    dis_med = statistics.median(timings["dis.get_instructions"])
    print()
    print(f"| Engine ({tag}) | Median ns/logical insn | MB/s | vs `dis.get_instructions` |")
    print("|---|---:|---:|---:|")
    median_rows: list[tuple[str, str, int, int, int, float, float, float]] = []
    for name, _ in engines:
        med = statistics.median(timings[name])
        mbs = (total_bytes / (med * total_logical * 1e-9)) / (1024 * 1024) if med > 0 else 0.0
        ratio = dis_med / med if med > 0 else 0.0
        print(f"| {name} | {med:.2f} | {mbs:.2f} | {ratio:.2f}x |")
        median_rows.append((tag, name, total_logical, total_dis_insns, physical_words, med, mbs, ratio))

    if args.csv is not None:
        args.csv.parent.mkdir(parents=True, exist_ok=True)
        with args.csv.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(
                ["stream", "round", "engine", "logical_insns", "dis_insns", "physical_words", "ns", "checksum"]
            )
            w.writerows(samples)
        med_path = args.csv.with_name(args.csv.stem + "_medians.csv")
        with med_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(
                [
                    "stream",
                    "engine",
                    "logical_insns",
                    "dis_insns",
                    "physical_words",
                    "median_ns_per_logical_insn",
                    "mbs",
                    "speedup_vs_dis",
                ]
            )
            w.writerows(median_rows)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
