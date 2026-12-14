"""Read the Mono 6.12.0.182 and dotnet/runtime v9.0.0 opcode.def listings.

Tests the installed Python package in raw-prefix mode. No source generation.
"""
import argparse
import csv
import hashlib
from pathlib import Path

from varcha import (Flow, Instruction, NeedMore, Profile, Status, Target, VarchaError, cil_mono_operator,
                    decode, step)

WIDTHS = {
    "InlineNone": 0, "ShortInlineVar": 1, "ShortInlineI": 1, "ShortInlineBrTarget": 1,
    "InlineVar": 2, "InlineI": 4, "ShortInlineR": 4, "InlineBrTarget": 4,
    "InlineField": 4, "InlineMethod": 4, "InlineSig": 4, "InlineString": 4,
    "InlineType": 4, "InlineTok": 4, "InlineR": 8, "InlineI8": 8,
    "InlineSwitch": 4,  # zero cases
}


def arity(signature):
    if signature.startswith("Var"):
        return None
    return 0 if signature.endswith("0") else 1 + signature.count("+")


def load(path, expected):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if blob != expected:
        raise ValueError(f"{path} differs from pinned source ({blob})")
    ops = {}
    for line in data.decode().splitlines():
        if not line.startswith("OPDEF("):
            continue
        row, = csv.reader([line[6:-1]], skipinitialspace=True)
        tag, name, pop, push, kind, _, size, hi, lo, flow = row
        if tag.startswith(("CEE_PREFIX", "CEE_UNUSED")) or hi == "0x00":
            continue
        code = int(lo, 16) | (int(hi, 16) << 8 if size == "2" else 0)
        assert code not in ops
        # The table lists immediate operand pops. Leave also clears the stack.
        pops = None if name in {"leave", "leave.s"} else arity(pop)
        ops[code] = (name, WIDTHS[kind], pops, arity(push), flow)
    return ops


def compare(mode, ops):
    profile = Profile(Target.CIL, mode, 1)
    for code in [*range(256), *range(0xfe00, 0xff00), *range(0xf000, 0xf100)]:
        header = code.to_bytes(1 if code <= 255 else 2, "big")
        case = (mode, hex(code))
        if code >> 8 == 0xf0:
            op = cil_mono_operator(code & 255, profile)
            assert (op is not None) == (code in ops), case
        if code not in ops:
            if code in {0xfe, 0xf0}:
                continue  # These are escape bytes, checked in the extended pages.
            try:
                decode(profile, header + bytes(8))
            except VarchaError as error:
                assert error.status in {Status.INVALID, Status.UNSUPPORTED}, case
            else:
                raise AssertionError(("unexpected assignment", case))
            continue
        name, width, pop, push, flow = ops[code]
        if code >> 8 == 0xf0:
            declared = Flow.TRAP if flow == "ERROR" else Flow[flow]
            assert (op.name, op.width, op.declared_pop, op.declared_push, op.declared_flow) == (
                name, width, pop, push, declared), case
            # The pinned JIT consumers disagree with opcode.def. Keep the
            # declaration checked separately from effective stack transport.
            if name == "mono_dyn_call":
                assert (pop, push) == (0, 1)
                pop, push = 2, 0
            assert (op.pop, op.push) == (pop, push), case
        data = header + (b"\x04" if name == "unaligned." else bytes(width))
        i = decode(profile, data + b"\x2a")
        if code >> 8 == 0xf0:
            assert i.flow == op.flow and i.cil_effects() == i.effects, case
        assert (i.code, i.mnemonic, i.bytes, i.advance) == (code, name, data, len(data)), case
        assert (i.effects.pop, i.effects.push) == (pop, push), (case, name, i.effects, pop, push)
        assert i.replay() == data and i.encode() == data, case
        assert Instruction.build(profile, code, *i.operands).encode() == data, case
        for split in range(1, len(data)):
            for final in [False, True]:
                try:
                    step(profile, data[:split], final_input=final)
                except VarchaError as error:
                    if final:
                        assert error.status == Status.TRUNCATED, case
                    else:
                        assert isinstance(error, NeedMore) and error.needed > 0, case
                else:
                    raise AssertionError((case, split, final))
    print(f"CIL {mode} matches {len(ops)} assigned identities, all other slots rejected")


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mono612", type=Path)
    parser.add_argument("dotnet9", type=Path)
    args = parser.parse_args()
    older = load(args.mono612, "43722f6d3282c75f335f64839cfc8e66c934da9d")
    newer = load(args.dotnet9, "47bccb295e99b2e41b353c056aa5d5b8c94cc645")
    standard = {c: row for c, row in newer.items() if c >> 8 != 0xf0}
    assert [len(t) for t in (standard, older, newer)] == [219, 250, 253]
    assert all(newer[c] == row for c, row in older.items())
    compare(335, standard)
    compare(612, older)
    compare(900, newer)


if __name__ == "__main__":
    main()
