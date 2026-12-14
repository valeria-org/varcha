"""Replay check_codeasm --requests TSV through the installed Python and C APIs."""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from pathlib import Path

import varcha as v


def operand(spec: str) -> v.Operand:
    tag, *fields = spec.split(":")
    values = list(map(int, fields))
    if tag == "m":
        return v.Operand.mem(v.Memory(*values))
    return {"r": v.Operand.reg, "s": v.Operand.signed, "i": v.Operand.imm,
            "t": v.Operand.target}[tag](*values)


def select(row: dict[str, str], p: v.Profile) -> v.Instruction:
    kind, name = row["api"], row["name"]
    args = [] if row["args"] == "-" else [operand(s) for s in row["args"].split(",")]
    if kind == "vector":
        decorators = v.EvexOptions(mask=int(row["mask"]), broadcast=bool(int(row["broadcast"])))
        options = v.VectorOptions(v.VectorPrefix(int(row["prefix"])), int(row["bits"]), decorators)
        return v.x86_select_vector(name, *args, options=options, profile=p)
    if kind == "flags":
        build = v.x86_push_flags if name.startswith("push") else v.x86_pop_flags
        return build({"f": 16, "d": 32, "q": 64}[name[-1]], profile=p)
    if kind == "moffs":
        return v.x86_mov_moffs(*args, address_bits=p.mode, profile=p)
    if kind == "reserved_nop":
        return v.x86_reserved_nop(int(name[-2:], 16), *args, profile=p)
    if kind == "retf":
        return v.x86_retf(p.mode, args[0].value if args else None, profile=p)
    if kind not in ("scalar", "wait"):
        raise ValueError(f"unknown form {kind}")
    i = v.x86_select(name, *args, flags=v.X86Modifiers(int(row["flags"])), profile=p)
    edits = int(row["edits"])
    return i.edit(modifiers=i.modifiers | edits) if edits else i


def check(row: dict[str, str]) -> str:
    p = v.Profile(v.Target.X86, *(int(row[k]) for k in ("mode", "options", "extensions", "hi", "ext2")))
    expected = row["status"]
    if row["api"] == "empty":
        a = v.X86Assembler(p)
        a.zero_bytes()
        out = a.assemble()
        if out.data or len(out.mappings) != 1 or out.mappings[0].length or expected != "ok":
            raise ValueError("empty marker was not preserved")
        return "empty"
    try:
        i = select(row, p)
    except v.VarchaError as exc:
        if exc.status.name.lower() != expected:
            raise
        return expected
    if expected != "ok":
        raise ValueError(f"expected {expected}, selection succeeded")
    ip = int(row["ip"])
    actual = i.encode(ip).hex()
    if (i.profile, i.code, i.modifiers, actual) != (p, int(row["code"]), int(row["modifiers"]), row["bytes"]):
        raise ValueError(f"unexpected form {i.code:#x} flags {i.modifiers:#x} or bytes {actual}")
    if row["api"] == "wait":
        a = v.X86Assembler(p)
        a.instruction("wait")
        a.emit(i)
        if a.assemble(ip).data.hex() != "9b" + actual:
            raise ValueError("waiting pair mismatch")
    return "instruction"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("requests", type=Path)
    counts, names = Counter(), set()
    with parser.parse_args().requests.open(encoding="utf-8-sig", newline="") as src:
        for line, row in enumerate(csv.DictReader(src, delimiter="\t"), 2):
            try:
                counts[check(row)] += 1
            except Exception as exc:
                raise RuntimeError(f"line {line} {row}") from exc
            names.add(row["method"])
    print(f"{len(names)} method names, {sum(counts.values())} typed requests, {dict(counts)}")
    if len(names) != 2280 or counts != Counter(instruction=35098, operand=564, invalid=2, profile=4, empty=3):
        raise SystemExit("Unexpected reference inventory")


if __name__ == "__main__":
    main()
