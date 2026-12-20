"""CIL operator inventory, using .NET 10.0.13 and eight pinned F0 maps.

Run with an installed Varcha wheel. The .NET helper only serializes
instruction fragments using System.Reflection.Metadata. No sample executes.
"""
import argparse
from collections import Counter
import csv
from pathlib import Path
import struct
import subprocess
import tempfile
import sys

import varcha as v

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_cil as ecma
import check_mono as mono
sys.path.pop(0)

O, A, T = v.Operand, v.CilArgument, v.CilTokenKind
IP = 19
TYPES = {
    "InlineType": T.TYPE, "InlineField": T.FIELD, "InlineMethod": T.METHOD,
    "InlineSig": T.SIGNATURE, "InlineString": T.STRING, "InlineTok": T.HANDLE,
}
PREFIXES = {"constrained.", "tail.", "readonly.", "volatile.", "unaligned.", "no."}


def emit():
    source = Path(__file__).resolve().parents[1]/"backends"/"cil"/"tests"/"operators.cs"
    with tempfile.TemporaryDirectory() as work:
        lines = subprocess.check_output(["dotnet", "run", "--file", source,
                                         "--verbosity", "quiet", "--artifacts-path", work], text=True)
    ops = {}
    for row in csv.reader(lines.splitlines(), delimiter="|"):
        if not row or row[0] != "op":
            continue
        _, code, name, kind, n, data = row
        code = int(code, 16)
        current = ops.setdefault(code, (name, kind, []))
        assert current[:2] == (name, kind) and int(n) == len(current[2])
        current[2].append(bytes.fromhex(data))
    assert len(ops) == 218 and all(len(w) == 2 for _, _, w in ops.values())
    # Reflection.Emit does not expose no. ECMA-335 III.2.2 specifies the
    # nonzero mask; validate its assignment against both Mono tables below.
    assert 0xfe19 not in ops
    ops[0xfe19] = "no.", "ShortInlineI", [b"\xfe\x19\x01", b"\xfe\x19\x07"]
    return ops


def args(name, kind, high, length):
    """Separate semantic expectations for the values the C# helper supplied."""
    if kind == "InlineNone":
        return A.NONE, ()
    if kind in TYPES:
        tag = {T.FIELD: 4, T.TYPE: 2, T.METHOD: 6, T.HANDLE: 2,
               T.STRING: 0x70, T.SIGNATURE: 0x11}[TYPES[kind]]
        return A.TOKEN, (O.index(tag << 24 | (0x1234 if high else 7)),)
    if kind == "InlineSwitch":
        count = 64 if high else 3
        return A.SWITCH, tuple(O.target((IP+length+17) if j % 2 else 0) for j in range(count))
    if kind.endswith("BrTarget"):
        return A.TARGET, (O.target(0 if high else IP+length+17),)
    if kind.endswith("Var"):
        maximum = 255 if kind == "ShortInlineVar" else 65535
        return A.VARIABLE, (O.index(maximum if high else 2),)
    if name == "no.":
        return A.CHECKS, (O.imm(7 if high else 1),)
    if name == "unaligned.":
        return A.ALIGNMENT, (O.imm(4 if high else 1),)
    if kind in {"ShortInlineR", "InlineR"}:
        data = (struct.pack("<f", -13.25 if high else 1.5) if kind == "ShortInlineR"
                else struct.pack("<d", -17.25 if high else 2.5))
        return A.FLOAT_BITS, (O.imm(int.from_bytes(data, "little")),)
    value = {"ShortInlineI": (-128, 127), "InlineI": (-31, (1 << 31)-1),
             "InlineI8": (-(1 << 63), (1 << 63)-1)}[kind][high]
    return A.SIGNED, (O.signed(value),)


def flow(name, declared):
    # Effective control projection. A debugger break can fall through, jmp
    # leaves the current method, and META prefixes have no independent edge.
    if name == "break" or declared == "META":
        return v.Flow.NEXT
    if name == "jmp":
        return v.Flow.INDIRECT
    if declared == "ERROR":
        return v.Flow.TRAP
    if declared == "COND_BRANCH":
        return v.Flow.CONDITIONAL
    return v.Flow[declared]


def rejects(fn, *args):
    try:
        fn(*args)
    except v.VarchaError as e:
        assert e.status in {v.Status.OPERAND, v.Status.INVALID, v.Status.PROFILE, v.Status.UNSUPPORTED}
    else:
        raise AssertionError((fn, args))


def compare(profile, inventory, standard, private):
    catalog = {o.code: o for o in v.cil_operators(profile)}
    grouped = {o.code: o for o in v.cil_operators(v.Profile(v.Target.CIL, profile.mode))}
    assert set(catalog) == set(grouped) == set(inventory) | {0xf000 | sub for sub in private}
    assert len(catalog) == len({o.mnemonic for o in catalog.values()})
    count = Counter()
    for code, op in catalog.items():
        mono_slot = code >> 8 == 0xf0
        if not mono_slot:
            name, kind, witnesses = inventory[code]
            expected_name, width, pop, push, ctrl = standard[code]
            assert name == expected_name and ecma.WIDTHS[kind] == width
            control = flow(name, ctrl)
            token = TYPES.get(kind)
        else:
            name, width, (pop, push), control, _ = private[code & 255]
            witnesses = [code.to_bytes(2, "big") + payload[:width] for payload in
                         (bytes.fromhex("1199aaee"), bytes.fromhex("fb33a277"))]
            token = None
        assert (op.mnemonic, op.width, op.token) == (name, width, token), (code, op)
        assert op.standalone and op.prefix == (name in PREFIXES)
        assert grouped[code].standalone != op.prefix
        first = None
        for high, wire in enumerate(witnesses):
            if mono_slot:
                if width:
                    role, make = (A.RUNTIME_INDEX, O.index) if width == 4 else (A.CONVERSION, O.imm)
                    values = (make(int.from_bytes(wire[2:], "little")),)
                else:
                    role, values = A.NONE, ()
            else:
                role, values = args(name, kind, high, len(wire))
            assert op.argument == role, op
            item = op.select(*values, ip=IP)
            assert not item.len and item.code == code and item.advance == len(wire)
            assert item.encode() == wire, (op, wire, item)
            original = v.decode(profile, wire, ip=IP)
            assert original.replay() == wire and item.render() == original.render()
            assert original.effects == item.effects == item.cil_effects()
            assert item.flow == original.flow == control, (op, item.flow, control)
            assert (item.effects.pop, item.effects.push) == (pop, push), (op, item.effects)
            assert (item.effects.reads, item.effects.writes) == (int(bool(width)), 0)
            if role == A.SWITCH:
                assert item.cil_switch_targets() == tuple(a.value for a in values)
            else:
                assert item.operands == values
            if token:
                assert item.cil_tokens() == (v.CilToken(values[0].value, token),)
                assert item.cil_token_sites()[0].offset == len(wire)-4
            else:
                assert not item.cil_tokens()
            packet = v.assemble([v.Block(IP, (item,))], branches=v.BranchPolicy.EXACT)
            assert packet.data == wire and packet.mappings[0].source_ip is None
            if not high:
                first = original
                if op.prefix:
                    rejects(grouped[code].select, *values)
                if token:
                    rejects(op.select, O.index(0))
                rejects(op.select, O.reg(0))
                rejects(original.edit(operands=(O.reg(0),)).encode)
            elif width:
                if role == A.SWITCH:
                    edited = first.with_cil_switch_targets(a.value for a in values)
                elif token:
                    edited = first.with_cil_tokens([values[0].value])
                else:
                    edited = first.edit(operands=values)
                assert edited.encode() == wire and edited.bytes == first.bytes
                assert edited.normalized().effects == item.effects
                count["changed"] += 1
            count["witnesses"] += 1
    count["standard"] = len(inventory)
    count["private"] = len(private)
    print(profile.mode, dict(count))
    return count


def main():
    if not __debug__:
        raise SystemExit("Run without -O to enable comparisons")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mono612", type=Path)
    parser.add_argument("dotnet9", type=Path)
    parser.add_argument("research", type=Path)
    config = parser.parse_args()
    listings = {612: (config.mono612, "43722f6d3282c75f335f64839cfc8e66c934da9d"),
                900: (config.dotnet9, "47bccb295e99b2e41b353c056aa5d5b8c94cc645")}
    older, newer = (ecma.load(*row) for row in listings.values())
    standard = {c: row for c, row in older.items() if c >> 8 != 0xf0}
    assert standard == {c: row for c, row in newer.items() if c >> 8 != 0xf0}
    inventory = emit()
    assert set(inventory) == set(standard)
    listings.update((mode, mono.resolve(config.research, name, digest))
                    for _, mode, _, name, digest in mono.SNAPSHOTS)
    private = {mode: mono.table(*row) for mode, row in listings.items()}
    names = {op[0] for table in private.values() for op in table.values()}
    assert len(names) == 43
    totals = Counter()
    for mode, table in [(335, {}), *private.items()]:
        p = v.Profile(v.Target.CIL, mode, 1)
        totals += compare(p, inventory, standard, table)
        for missing in names - {op[0] for op in table.values()}:
            rejects(v.cil_select, p, missing)
    assert totals["private"] == 195 and totals["standard"] == 9*219
    print("CIL profile-local totals", dict(totals))


if __name__ == "__main__":
    main()
