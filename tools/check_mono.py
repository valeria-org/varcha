"""Compare installed Varcha bindings to six pinned Mono F0 snapshots.

The argument points at fNET/research. No input methods are executed.
"""
import argparse
import csv
import hashlib
from pathlib import Path

from varcha import (Flow, Instruction, NeedMore, Profile, Status, Target, VarchaError,
                    cil_mono_operator, decode, step)


SNAPSHOTS = (
    ("mono-2002-07", 200207, 7, "mono-july2002-opcode.def", "de1d7893ef12fb12e359c52f532c6e046fbe78c0"),
    ("mono-2004-03", 200403, 12, "mono-march2004-opcode.def", "8ff91f89bb7fa56e9caa51ebb3840e665acb47ad"),
    ("mono-2004-05", 200405, 15, "mono-may2004-opcode.def", "0c933fa75ccf23ad62b766aaa0d31299fbf55d3f"),
    ("mono-2018-06", 201806, 31, "mono-opcode-history-audit.tsv", "6b76a425625a981de375b49146f8663f893b13f9"),
    # Exact upstream blob at mono/mono 2cee7211 is 99e7be81...; ff5973b4... has one extra trailing LF.
    ("mono-2018-09", 201809, 30, "mono-legacy-getter-opcode.def",
     ("99e7be8195aeb5ff1878522120069c9a652919ed", "ff5973b4d93925255390ed7a5c755f06ef22bc76")),
    ("mono-runtime-b9bafb9d", 1000, 35, "mono-opcode.def", "049c0500b66bd198161b03eeb07273ede99b6cd2"),
)

FALLBACKS = {
    "mono-opcode-history-audit.tsv": ("mono-june2018-opcode.def", "ecf7e26c4090198c4176a3d4dd277ccb42a0ab57"),
}


def resolve(directory, filename, expected):
    path = directory / filename
    if not path.exists() and filename in FALLBACKS:
        fallback, digest = FALLBACKS[filename]
        return directory / fallback, digest
    return path, expected


def arity(signature):
    if signature.startswith("Var"):
        return None
    return 0 if signature.endswith("0") else signature.count("+") + 1


def table(path, expected):
    allowed = (expected,) if isinstance(expected, str) else expected
    data = path.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if digest not in allowed:
        raise ValueError(f"{path} differs from pinned source ({digest})")
    result = {}
    for line in data.decode().splitlines():
        if line.startswith("OPDEF(CEE_MONO_"):
            _, name, pop, push, kind, _, size, hi, lo, flow = next(csv.reader([line[6:-1]], skipinitialspace=True))
            assert size == "2"
        elif line.startswith("832e31227b921b383aec433d7ca161f322fa7249\t"):
            _, _, name, kind, pop, push, hi, lo, flow = line.split("\t")
        else:
            continue
        sub = int(lo, 16)
        assert hi == "0xF0" and sub not in result
        counts = arity(pop), arity(push)
        declared = counts, Flow.TRAP if flow == "ERROR" else Flow[flow]
        if name == "mono_dyn_call":
            # The pinned 2018 and b9bafb9d JIT consumers remove two values.
            assert counts == (0, 1)
            counts = 2, 0
        if name in ("mono_icall", "mono_dyn_call"):
            flow = "CALL"
        elif name == "mono_ldnativeobj":
            flow = "NEXT"
        elif flow == "ERROR":
            flow = "TRAP"
        width = {"InlineNone": 0, "ShortInlineI": 1, "InlineI": 4, "InlineType": 4, "InlineSig": 4}[kind]
        result[sub] = name, width, counts, Flow[flow], declared
    return result


def compare(profile, listing):
    for sub in range(256):
        data = bytes([0xf0, sub, 0xfb, 0xa2, 0x33, 0x88, 0x2a])
        case = profile.mode, hex(sub)
        op = cil_mono_operator(sub, profile)
        assert (op is not None) == (sub in listing), case
        try:
            i = decode(profile, data)
        except VarchaError as error:
            assert sub not in listing and error.status in (Status.INVALID, Status.UNSUPPORTED), (case, error)
            continue
        name, width, counts, flow, declared = listing[sub]
        assert ((op.declared_pop, op.declared_push), op.declared_flow) == declared, case
        assert (op.name, op.width, (op.pop, op.push), op.flow) == (name, width, counts, flow), case
        wire = data[:2 + width]
        assert (i.mnemonic, i.code, i.flow) == (name, 0xf000 + sub, flow), case
        assert i.advance == len(wire) and i.replay() == i.encode() == i.bytes == wire, case
        assert (i.effects.pop, i.effects.push) == counts, case
        assert i.cil_tokens() == () and i.cil_effects() == i.effects, case
        assert str(i) == name + {0: "", 1: " 0xfb", 4: " 0x8833a2fb"}[width], case
        assert Instruction.build(profile, i.code, *i.operands).encode() == wire, case
        for split in range(1, len(wire)):
            for final in (False, True):
                try:
                    step(profile, wire[:split], final_input=final)
                except VarchaError as error:
                    if final:
                        assert error.status == Status.TRUNCATED, case
                    else:
                        assert isinstance(error, NeedMore) and error.needed > 0, case
                else:
                    raise AssertionError((case, split, final))


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("research", type=Path)
    args = parser.parse_args()
    names = set()
    for preset, mode, count, filename, blob in SNAPSHOTS:
        profile = Profile.named(Target.CIL, preset)
        assert profile == Profile(Target.CIL, mode)
        listing = table(*resolve(args.research, filename, blob))
        assert len(listing) == count
        names.update(row[0] for row in listing.values())
        compare(profile, listing)
        print(f"{preset} matched {count} private assignments and rejected {256 - count} holes")
    assert len(names) == 43


if __name__ == "__main__":
    main()
