"""Cross-check LLVM 21.1.0 Thumb MC fixtures using an installed Varcha library.

Pass the directory containing the pinned mve-*.s files. The input assembly
is inert. Only literal encoding comments reach the external disassembler.
"""
import argparse
from collections import Counter
import csv
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess

import varcha as v

DIGEST = "5f2db34bb092d34e64b000e292b5d019027560eff6aa99f685da79c63e15d5c4"
ENC = re.compile(r"(?:CHECK|CHECK-NOFP|V81M|FP16|FP32|FP64|MVE)(?:-NEXT)?:\s+"
                 r"([^@]+?)\s*@\s*encoding:\s*\[([^]]*)\]")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def examples(root):
    digest = sha256()
    words = {}
    count = 0
    for p in sorted(root.glob("mve-*.s")):
        data = p.read_bytes().replace(b"\r\n", b"\n")
        digest.update(p.name.encode() + b"\0" + data)
        for n, line in enumerate(data.decode().splitlines(), 1):
            m = ENC.search(line)
            if not m or "-NOT:" in line or "'" in m[2]:
                continue
            raw = bytes(int(x, 0) for x in m[2].split(","))
            if len(raw) == 4:
                words[raw] = f"{p.name}:{n}"
                count += 1
    require(digest.hexdigest() == DIGEST, "Expected LLVM llvmorg-21.1.0 llvm/test/MC/ARM/mve-*.s")
    require((count, len(words)) == (1912, 1138), (count, len(words)))
    return words


def oracle(exe, words, fp):
    def line(raw):
        return "[" + " ".join(f"0x{x:02x}" for x in raw) + "]"

    items = []
    for raw in words:
        items.append(line(raw))
        if (raw[1] in (0xfe, 0xee) and raw[0] & 0x81 == 1 and raw[3] & 15 == 15
                and (raw[0] & 64 or raw[3] & 224)):
            # Drain potential VPT slots so subsequent witnesses stand alone.
            items.extend([line(bytes.fromhex("02ef4628"))] * 4)
    attr = "+mve.fp,+fp64" if fp else "+mve"
    result = subprocess.run([exe, "-triple=thumbv8.1m.main", "-mattr=" + attr,
                             "-disassemble", "-show-encoding"],
                            text=True, capture_output=True, input="\n".join(items) + "\n")
    bad = {items[int(n) - 1] for n in re.findall(
        r"^<stdin>:(\d+):\d+: (?:error|warning):", result.stderr, re.M)}
    known = {}
    for entry in result.stdout.splitlines():
        m = re.search(r"(.+?)\s+@\s+encoding:\s+\[([^\]]+)\]", entry)
        if not m:
            continue
        raw = bytes(int(c, 0) for c in m[2].split(","))
        text = m[1].strip().replace("\t", " ")
        if raw in words and line(raw) not in bad and not text.startswith(("vaddt.", "vadde.")):
            known[raw] = text
    require(len(known) == (1138 if fp else 983), (attr, len(known), result.stderr[:250]))
    return known


def normalize(text):
    text = "".join(text.lower().split())
    if text.startswith("vmov.f32q") and "#" in text:
        name, imm = text.split("#")
        return name + "#" + struct.pack(">f", float(imm)).hex()
    return text


def check(p, raw, expected, source):
    context = source, raw.hex(), expected
    try:
        i = v.decode(p, raw)
    except v.VarchaError as err:
        return err.status.name, ""
    require(i.available and i.bytes == i.replay() == i.encode() == raw, context)
    shown = i.format()
    if expected.startswith(("wlstp.", "letp ")):
        # Thumb loop displacements are relative to the instruction address + 4.
        base, offset = expected.rsplit("#", 1)
        destination = (int(offset, 0) + 4) & 0xffff_ffff
        require(i.operands[-1] == v.Operand.target(destination), context)
        expected = base + hex(destination)
    require(normalize(shown) == normalize(expected), (*context, shown))
    if (effects := i.arm_mve_info()) is not None:
        built = v.arm_mve_make(p, i.code, *i.operands)
        require(built.encode() == raw and built.arm_mve_info() == effects, context)
    elif (effects := i.arm_loop_info()) is not None:
        built = v.arm_loop_make(p, i.code, *i.operands)
        require(built.encode() == raw and built.arm_loop_info() == effects, context)
    return "match", shown


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--llvm-mc", default="llvm-mc")
    parser.add_argument("--tsv", type=Path)
    args = parser.parse_args()
    words = examples(args.directory)
    ops = v.profile_options(v.Target.ARM)
    base = v.Profile.named(v.Target.ARM, "t32-mve")
    full = replace(base, options=base.options | ops["m-fp64"] | ops["fp16"],
                   extensions_hi=v.profile_extensions_hi(v.Target.ARM)["mve-fp"])
    rows = []
    for fp, p in enumerate([base, full]):
        cases = oracle(args.llvm_mc, words, fp)
        totals = Counter()
        for raw, expected in cases.items():
            status, text = check(p, raw, expected, words[raw])
            rows.append((fp, words[raw], raw.hex(), status, text, expected))
            totals[status] += 1
        print("MVE-FP" if fp else "MVE", len(cases), dict(totals))
        require(totals == {"match": len(cases)}, totals)
    if args.tsv:
        with args.tsv.open("w", newline="", encoding="utf-8") as stream:
            out = csv.writer(stream, delimiter="\t")
            out.writerow(["floating", "source", "little_endian", "status", "varcha", "llvm"])
            out.writerows(rows)


if __name__ == "__main__":
    main()
