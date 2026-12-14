"""Compare the C ABI through the installed Python package with execution-specs.

The expected input is the source tree at commit c6b189512483884d9cf10faef40bd186703a0803.
Only text from the eleven Ops declarations and testing opcode descriptors is
parsed. No reference code is executed.
"""
import argparse
import ast
import csv
import hashlib
from pathlib import Path

from varcha import (Bind, Block, Cursor, EvmAssembler, EvmDependency, Flow,
                    Instruction, Label, NeedMore, Operand, Profile, Reference,
                    Status, Target, VarchaError, assemble, evm_declare_jump,
                    evm_dependency, evm_is_jumpdest, evm_jump_address, evm_opcode,
                    evm_push, evm_simple, step)


def read_ops(root, row):
    path = root / "src/ethereum/forks" / row["profile"] / "vm/instructions/__init__.py"
    data = path.read_bytes().replace(b"\r\n", b"\n")
    blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if blob != row["blob"]:
        raise ValueError(f"{path} differs from pinned source ({blob})")
    enum, = [node for node in ast.parse(data).body
             if isinstance(node, ast.ClassDef) and node.name == "Ops"]
    ops = {}
    for item in enum.body:
        if not isinstance(item, ast.Assign):
            continue
        name, = item.targets
        byte = ast.literal_eval(item.value)
        assert isinstance(byte, int) and 0 <= byte <= 255 and byte not in ops
        ops[byte] = "KECCAK256" if name.id == "KECCAK" else name.id
    assert len(ops) == int(row["assigned"]) and 0xfe not in ops
    return ops


def stack_reference(root):
    """Parse the paired testing package directly, with no import of the reference."""
    data = (root / "packages/testing/src/execution_testing/vm/opcodes.py").read_bytes()
    data = data.replace(b"\r\n", b"\n")
    blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if blob != "c8fbe90618c6186fc628fc68f787ede844c0cd25":
        raise ValueError(f"unrecognized stack descriptor revision {blob}")
    enum, = [node for node in ast.parse(data).body
             if isinstance(node, ast.ClassDef) and node.name == "Opcodes"]
    fields = {"popped_stack_items", "pushed_stack_items", "min_stack_height"}
    descriptors = {}
    for node in enum.body:
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        expr = node.value
        if not isinstance(expr.func, ast.Name) or expr.func.id != "Opcode":
            continue
        byte = ast.literal_eval(expr.args[0])
        attrs = {k.arg: ast.literal_eval(k.value) for k in expr.keywords if k.arg in fields}
        pop = attrs.get("popped_stack_items", 0)
        expected = (pop, attrs.get("pushed_stack_items", 0), attrs.get("min_stack_height", pop))
        assert descriptors.setdefault(byte, expected) == expected
    assert len(descriptors) == 160
    return descriptors


def requires_context(action, *args):
    try:
        action(*args)
    except VarchaError as error:
        assert error.status == Status.CONTEXT, error
    else:
        raise AssertionError((action, args))


def compare_control(profile, ops):
    """Apply the reference runtime.py instruction-boundary rule from the pinned Ops.

    Compute address-width transitions algebraically, independently of layout.
    No bytecode or reference Python is run.
    """
    slot = {name: byte for byte, name in ops.items()}
    width_at = {byte: int(name[4:]) for byte, name in ops.items() if name.startswith("PUSH")}
    dest = slot["JUMPDEST"]
    target = evm_simple(dest, profile)

    def boundaries(raw):
        ip = 0
        while ip < len(raw):
            if raw[ip] == dest:
                yield ip
            ip += 1 + width_at.get(raw[ip], 0)

    def check(result, expected, base, address):
        assert result.data == expected, (profile, result, expected)
        assert list(boundaries(expected)) == [address - base]
        fix, = result.fixups
        assert (fix.target, fix.length, fix.offset) == (address, len(expected) - 3, 1)

    for branch in ("JUMP", "JUMPI"):
        for width in range(1, 8):
            # At the boundary, a minimum-length push can just reach the target.
            # One byte later it needs another payload byte, which shifts it again.
            limit = (1 << (8 * width)) - 1
            for beyond in (0, 1):
                base = limit - (width + 2) + beyond
                address = limit + 2 * beyond
                a = EvmAssembler(profile)
                end = a.label()
                a.jump(end, conditional=branch == "JUMPI")
                a.jumpdest(end)
                n = width + beyond
                expected = (bytes([slot[f"PUSH{n}"]]) + address.to_bytes(n, "big")
                            + bytes([slot[branch], dest]))
                check(a.assemble(base=base), expected, base, address)
                # Reuse a complete PUSH32 from the source program and rebind its
                # old target at byte 34. This exercises the independent source map.
                src = bytes([slot["PUSH32"]]) + (34).to_bytes(32, "big") + bytes([slot[branch], dest])
                instructions = [step(profile, src[i:], Cursor(i))[0] for i in (0, 33, 34)]
                instructions[0] = evm_declare_jump(instructions[0], automatic=True)
                check(assemble([Block(base, instructions)]), expected, base, address)

        # A zero target is the only variable-width result requiring a fork gate.
        l = Label()
        jump = evm_simple(slot[branch], profile)
        caller = Block(0x100, (Reference(evm_jump_address(0, profile), 0, l), jump))
        built = assemble((caller, Block(0, (Bind(l), target))))
        zero = bytes([slot["PUSH0"]]) if "PUSH0" in slot else bytes([slot["PUSH1"], 0])
        assert built.data == zero + bytes([slot[branch], dest])
        for n in range(1, 33):
            fixed = Reference(evm_jump_address(0, profile, width=n), 0, l)
            built = assemble((Block(0x100, (fixed, jump)), Block(1, (Bind(l), target))))
            assert built.data == bytes([slot[f"PUSH{n}"]]) + (1).to_bytes(n, "big") + bytes([slot[branch], dest])

    for width in range(1, 33):
        raw = bytes([slot[f"PUSH{width}"]]) + bytes([dest]) * (width + 1)
        assert list(boundaries(raw)) == [width + 1]
        for offset in range(1, width + 2):
            assert evm_is_jumpdest(raw, offset) == (offset == width + 1)
            prefix = Block(0, (raw[:1], raw[1:offset]))
            # Place the target first in packed order, then the lower-address
            # prefix. Interior 5b bytes must remain data across both boundaries.
            blocks = (Block(offset, (Bind(l), target)), caller, prefix)
            if offset <= width:
                requires_context(assemble, blocks)
            else:
                assert assemble(blocks).block_bytes(0) == bytes([dest])


def compare(profile, ops, descriptors, first_seen):
    short = 0
    for byte in range(256):
        name = ops.get(byte)
        trap = byte == 0xfe
        width = int(name[4:]) if name and name.startswith("PUSH") else 0
        raw = bytes([byte]) + bytes(range(0xa0, 0xa0 + width))
        start = Cursor(0x10)
        i, after = step(profile, raw + b"\x5b", start)
        case = (profile, hex(byte), name)
        info = evm_opcode(byte, profile)
        assert bool(info and info.available) == (name is not None or trap), case
        assert i.code == byte and i.available == (name is not None or trap), case
        assert i.bytes == raw and i.replay() == raw, case
        assert i.advance == len(raw) and after.ip == start.ip + len(raw), case
        assert after.position == len(raw), case
        if name is None:
            assert i.flow == Flow.TRAP, case
        if not i.available:
            try:
                i.encode()
            except VarchaError as error:
                assert error.status == Status.PROFILE, case
            else:
                raise AssertionError(case)
            continue
        assert i.mnemonic == (name or "INVALID"), case
        expected_dep = (EvmDependency[name] if name in {"JUMP", "JUMPI", "PC", "CODECOPY", "CODESIZE"}
                        else None)
        assert evm_dependency(i) == expected_dep, case
        if expected_dep:
            requires_context(assemble, [Block(1, (i,))])
        assert info.name == i.mnemonic
        assert (info.pop, info.push) == (i.effects.pop, i.effects.push)
        assert (info.pop, info.push, info.depth) == descriptors[byte], case
        assert info.introduced == first_seen.setdefault(byte, profile), case
        if i.mnemonic.startswith("DUP"):
            assert info.depth == int(i.mnemonic[3:])
        if i.mnemonic.startswith("SWAP"):
            assert info.depth == 1 + int(i.mnemonic[4:])
        built = evm_push(raw[1:], profile) if width else evm_simple(byte, profile)
        assert built.encode() == raw and built.format() == i.format(), case
        assert evm_is_jumpdest(raw + b"\x5b", len(raw)), case
        operands = (Operand.raw(raw[1:]),) if width else ()
        assert i.operands == operands, case
        assert i.encode() == raw, case
        assert Instruction.build(profile, byte, *operands).encode() == raw, case
        expected = i.mnemonic + (" 0x" + raw[1:].hex() if width else "")
        assert i.format() == expected, case
        for n in range(1, width + 1):
            partial = raw[:n]
            try:
                step(profile, partial, start, final_input=False)
            except NeedMore as error:
                assert error.needed == len(raw) - n, case
            else:
                raise AssertionError((case, n))
            item, cursor = step(profile, partial, start)
            assert item.replay() == partial and item.encode() == partial.ljust(len(raw), b"\0"), case
            assert item.evm_value() == int.from_bytes(partial[1:].ljust(width, b"\0"), "big")
            assert not evm_is_jumpdest(partial + b"\x5b", n), case
            assert cursor.ip == after.ip and cursor.position == n, case
            assert evm_dependency(item) == EvmDependency.SHORT_PUSH, case
            requires_context(evm_declare_jump, item)
            placed = assemble((Block(0, (item,)),))
            assert placed.data == partial.ljust(width + 1, b"\0")
            assert placed.mappings[0].source_len == n
            short += 1
    assert short == 528


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path)
    args = parser.parse_args()
    with (Path(__file__).resolve().parents[1] / "coverage/evm.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert [int(r["mode"]) for r in rows] == list(range(11))
    descriptors = stack_reference(args.spec)
    first_seen = {}
    for row in rows:
        ops = read_ops(args.spec, row)
        profile = Profile(Target.EVM, int(row["mode"]))
        compare(profile, ops, descriptors, first_seen)
        compare_control(profile, ops)
        print(f"{row['profile']} {len(ops)} assigned, 1 explicit trap, "
              f"{255-len(ops)} unavailable, 528 partial PUSH payloads")
    print("Per profile: 56 generated/relocated branch-width boundaries, 66 exact or zero "
          "targets, 528 hidden and 32 valid cross-block JUMPDESTs")
    print(f"EVM stack pop/push/depth checked for {len(first_seen)} distinct bytes, "
          f"{sum(int(row['assigned']) + 1 for row in rows)} profile and byte combinations")


if __name__ == "__main__":
    main()
