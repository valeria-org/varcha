"""Check REX2 CPUID conjunctions on XED-confirmed legacy instructions.

Supply the pinned XED archive, report directory and XED adapter as for
check_xed_inventory.py. The independent inputs are instruction slot, ISA
set, legacy bytes and XED's confirmation after inserting REX2. No instruction
under examination is executed.
"""
import argparse
from collections import Counter
from dataclasses import replace
import csv
from hashlib import sha256
from pathlib import Path
import sys

import varcha as v

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_scalar_cpuid import fields, expected, witnesses, cpuid_test, check_cpuid
from check_xed_inventory import decoded, profile, require, xed
sys.path.pop(0)


BASE = {"I86", "I186", "I386", "I486REAL", "I286REAL", "I286PROTECTED", "LONGMODE"}
APX = cpuid_test("apx_f.7.1.edx.21")


def prefix(raw):
    data = bytes.fromhex(raw)
    pos = 0
    while data[pos] in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3):
        pos += 1
    end = pos
    rex = 0
    if 0x40 <= data[end] <= 0x4f:
        rex = data[end] & 15
        end += 1
    if data[end] == 15:
        rex |= 0x80
        end += 1
        if data[end] in (0x38, 0x3a):
            return None
    return (data[:pos] + bytes([0xd5, rex]) + data[end:]).hex()


def candidates(archive, report):
    # Use the scalar batches' independent XED column definitions and
    # documented exceptions. Keep only the ALL chip's long-mode selection.
    columns = {}
    for legacy in (False, True):
        table = fields(archive, legacy)
        for mode, slot, form, name, label, chip, raw in witnesses(report, legacy):
            if mode == "64" and chip == "ALL":
                columns[slot, raw] = expected(table, name, label, mode, raw)[0]
    with (report / "slots.tsv").open(encoding="utf-8", newline="") as stream:
        slots = {r["slot"]: (r["iform"], r["iclass"], r["isa_set"])
                 for r in csv.DictReader(stream, delimiter="\t")
                 if r["mode"] == "64" and r["space"] == "legacy" and "NOREX2=1" not in r["pattern"]}
    with (report / "witnesses.tsv").open(encoding="utf-8", newline="") as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            slot, raw = r["slot"], r["input"]
            if r["mode"] != "64" or slot not in slots or r["chip"] != "ALL":
                continue
            form, name, label = slots[slot]
            if (slot, raw) in columns:
                groups = columns[slot, raw]
            elif label in BASE and name != "UDB":
                groups = ((),)
            else:
                continue
            h = prefix(raw)
            if h is not None and len(h) <= 30:
                yield h, int(slot), form, label, raw, groups


def verify(args):
    samples = list(candidates(args.archive, args.report))
    oracle = {h: (slot, form) for mode, h, form, slot, _ in
              decoded(xed(args, "ALL", sorted({sample[0] for sample in samples}))) if mode == 64}
    digest = sha256()
    counts = Counter()
    seen = set()
    apx_mask = v.profile_options(v.Target.X86)["apx"]
    for h, slot, form, label, raw, groups in samples:
        if oracle.get(h) != (slot, form):
            counts["other"] += 1
            continue
        category = "unknown"
        expression = None
        if label.startswith("VIA_PADLOCK") or form == "FEMMS":
            # Documented separately as an unverified cross-vendor combination.
            category = "cross-vendor"
        elif label == "MPX":
            category = "nop"
        elif groups and len(groups) + sum(map(len, groups)) <= 5:
            expression = tuple(sorted(tuple(sorted((*group, APX))) for group in groups))
            category = "base" if groups == ((),) else "alternative" if len(groups) > 1 else "single"
        digest.update(f"{slot} {form} {raw} {h} {expression}\n".encode())
        counts[category] += 1
        seen.add(slot)
        data = bytes.fromhex(h)
        p, _ = profile(64, form, "ALL")
        if category == "cross-vendor":
            try:
                v.decode(p, data)
            except v.VarchaError as error:
                require(error.status == v.Status.INVALID, (h, slot, error))
                continue
            raise ValueError(f"Review newly recognized cross-vendor encoding {h} {form}")
        inst = v.decode(p, data)
        if category == "nop":
            require(inst.mnemonic == "reservednop", (h, slot, form))
        else:
            original = v.decode(p, bytes.fromhex(raw))
            require(inst.mnemonic == original.mnemonic, (h, raw, form, inst.mnemonic, original.mnemonic))
        off = v.decode(replace(p, options=p.options & ~apx_mask), data)
        require(not off.available and off.code == inst.code, (h, slot, form))
        check_cpuid(off, expression, data)
        require(inst.advance == len(data) and inst.modifiers & 4, (h, slot, form))
        check_cpuid(inst, expression, data)
    require(len(seen) == 1422 and counts == {
        "single": 2924, "base": 11710, "alternative": 88, "unknown": 49,
        "cross-vendor": 55, "nop": 97, "other": 226,
    }, (len(seen), counts))
    require(digest.hexdigest() == "923fdda0d84e06d3c6877be3410aa723afc86cdcd1787755c8c650e114b7c627",
            ("REX2 CPUID witness drift", digest.hexdigest()))
    print("REX2 CPUID", len(seen), dict(counts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("oracle", type=Path)
    verify(parser.parse_args())
