"""Verify the non-vector Core 1 and Core 2 inventory through installed bindings.

All reference sources and WABT tools are local. Only compile, disassemble
and validate modules. Neither Node nor WABT instantiates a module.
"""
import argparse
import csv
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

from varcha import (Instruction, NeedMore, Operand, Profile, Status, Target, VarchaError,
                    WasmModule, WasmValidationError, decode, step)

WG1 = "977f97014c962f7bd1291fcc6d28b41a924882bf"
WG2 = "fffc6e12fa454e475455a7b58d3b5dc343980c10"
WABT = "wabt-1.0.39"


def pinned(path: Path, expected: str) -> str:
    data = path.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if digest != expected:
        raise ValueError(f"{path} differs from pinned source ({digest})")
    return data.decode()


def operators(root: Path, revision: str, digest: str) -> dict[int, str]:
    source = pinned(root / f"spec-{revision}" / "interpreter/binary/decode.ml", digest)
    text = source[source.index("  | 0x00 -> unreachable"):].split("and instr_block", 1)[0]
    text = text.split("  | 0xfd ->", 1)[0]
    # These two decoders give one explicit arm per assigned direct opcode
    # and one per assigned FC subopcode. Else and end delimit instruction lists.
    result = {}
    arms = re.split(r"^  \| (0x[0-9a-f]{2}) ->", text.split("  | 0xfc as b", 1)[0], flags=re.M)
    for key, body in zip(arms[1::2], arms[2::2]):
        code = int(key, 16)
        assert code not in result
        result[code] = body.split("\n  |", 1)[0]
    fc = re.split(r"^    \| (0x[0-9a-f]{2})l ->", text, flags=re.M)
    for key, body in zip(fc[1::2], fc[2::2]):
        code = 0xfc00 | int(key, 16)
        assert code not in result
        result[code] = body
    return result


@dataclass(frozen=True)
class Op:
    code: int
    name: str
    inputs: tuple[str, ...]
    result: str
    memory: int


def inventory(root: Path) -> tuple[dict[int, Op], dict[int, Op]]:
    mvp = operators(root, WG1, "cff17feaad4554a29d44b9516e0c5a363e29bc89")
    core = operators(root, WG2, "43de4553b0e6920d6a22c5362c85cd93f07c6ce9")
    assert mvp.keys() < core.keys() and (len(mvp), len(core)) == (172, 201)
    source = pinned(root / WABT / "include/wabt/opcode.def", "4218a30b8077038b2eaa3016ead11e58f381bede")
    ops = {}
    for line in source.splitlines():
        if not line.startswith("WABT_OPCODE("):
            continue
        fields = next(csv.reader([line[12:-1]], skipinitialspace=True))
        ret, *args = fields[:4]
        memory, prefix, slot, _, name = fields[4:9]
        if prefix not in ("0", "0xfc"):
            continue
        code = int(prefix, 0) << 8 | int(slot, 16)
        if code not in core:
            continue
        assert code not in ops
        ops[code] = Op(code, name, tuple(t.lower() for t in args if t != "___"),
                       ret.lower() if ret != "___" else "", int(memory))
    assert ops.keys() == core.keys()
    for ref in (mvp, core):
        for code, body in ref.items():
            symbol = ops[code].name.replace(".", "_")
            symbol = {"if": "if_", "else": "ELSE", "end": "END"}.get(symbol, symbol)
            assert re.search(rf"\b{symbol}\b", body), (hex(code), symbol, body)
            assert bool(ops[code].memory) == ("memop s" in body), hex(code)
    return {n: ops[n] for n in mvp}, ops


# WABT uses placeholders for context-dependent types. Pick concrete,
# valid signatures for these witnesses. Scalar memory uses i32 addresses.
CONTEXT = {
    0x1a: (("i32",), ""), 0x1b: (("i32", "i32", "i32"), "i32"),
    0x1c: (("i64", "i64", "i32"), "i64"),
    0x20: ((), "i32"), 0x21: (("i32",), ""), 0x22: (("i32",), "i32"),
    0x23: ((), "i32"), 0x24: (("i32",), ""),
    0x25: (("i32",), "funcref"), 0x26: (("i32", "funcref"), ""),
    0xd0: ((), "externref"), 0xd1: (("funcref",), "i32"), 0xd2: ((), "funcref"),
    0xfc0f: (("funcref", "i32"), "i32"), 0xfc10: ((), "i32"),
    0xfc11: (("i32", "funcref", "i32"), ""),
}

# Keep independent operand expectations for signed values, float bits,
# structured depths and distinct index spaces in the compiled fixtures.
idx, depth, imm = Operand.index, Operand.depth, Operand.imm
CONTROL = {
    0x02: ("block end", (Operand.signed(-64),)),
    0x03: ("loop end", (Operand.signed(-64),)),
    0x04: ("i32.const 0 if end", (Operand.signed(-64),)),
    0x05: ("i32.const 0 if nop else nop end", ()),
    0x0b: ("", ()),
    0x0c: ("block br 1 end", (depth(1),)),
    0x0d: ("block i32.const 0 br_if 1 end", (depth(1),)),
    0x0e: ("block i32.const 0 br_table 1 0 1 end", (Operand.raw(b"\1\0"), depth(1))),
    0x10: ("call 0", (idx(0),)),
    0x11: ("i32.const 0 call_indirect (type 0)", (idx(0), idx(0))),
}
ARGS = {
    0x1c: (" (result i64)", (Operand.raw(b"\x7e"),)),
    0x41: (" -129", (Operand.signed(-129),)), 0x42: (" 4294967297", (Operand.signed(4294967297),)),
    0x43: (" 1.5", (imm(0x3fc00000),)), 0x44: (" -2.5", (imm(0xc004000000000000),)),
    0xd0: (" extern", (imm(0x6f),)), 0xd2: (" 0", (idx(0),)),
    0xfc08: (" 0", (idx(0), idx(0))), 0xfc09: (" 0", (idx(0),)),
    0xfc0a: ("", (idx(0), idx(0))), 0xfc0b: ("", (idx(0),)),
    0xfc0c: (" 1 0", (idx(0), idx(1))), 0xfc0d: (" 0", (idx(0),)),
    0xfc0e: (" 0 1", (idx(0), idx(1))),
}


def witness(op: Op) -> tuple[str, tuple[Operand, ...]]:
    code = op.code
    if code in CONTROL:
        body, args = CONTROL[code]
        return f"(func {body})", args
    if op.memory:
        suffix = f" offset=129 align={op.memory}"
        args = imm(op.memory.bit_length() - 1), idx(0), imm(129)
    elif code in (0x20, 0x21, 0x22, 0x25, 0x26, 0xfc0f, 0xfc10, 0xfc11):
        suffix, args = " 1", (idx(1),)
    elif code in (0x23, 0x24):
        suffix, args = " 0", (idx(0),)
    elif code in (0x3f, 0x40):
        suffix, args = "", (idx(0),)
    else:
        suffix, args = ARGS.get(code, ("", ()))
    types, result = CONTEXT.get(code, (op.inputs, op.result))
    values = " ".join("ref.null func" if t == "funcref" else f"{t}.const 0" for t in types)
    returns = f"(result {result})" if result else ""
    return f"(func {returns} (local i32 i32) {values} {op.name}{suffix})", args


def run_tool(root: Path, tool: str, *args: str | Path) -> str:
    path = root / WABT / "bin" / (tool + (".exe" if os.name == "nt" else ""))
    return subprocess.check_output([path, *args], text=True)


def compile_module(root: Path, working: Path, ops: dict[int, Op], mvp: bool):
    prelude = ('(module (type (func)) (import "m" "f" (func (type 0))) '
               '(memory 1) (table 4 funcref) (global (mut i32) (i32.const 3))')
    if not mvp:
        prelude += ' (table 2 funcref) (elem func 0) (data "x")'
    source = working / "scalar.wat"
    module = source.with_suffix(".wasm")
    source.write_text("\n".join([prelude, *(witness(op)[0] for op in ops.values()), ")"]), encoding="ascii")
    flags = ["--disable-simd"]
    if mvp:
        flags.extend(["--disable-" + f for f in ("saturating-float-to-int", "sign-extension",
                                                 "multi-value", "bulk-memory", "reference-types")])
    run_tool(root, "wat2wasm", *flags, source, "-o", module)
    run_tool(root, "wasm-validate", *flags, module)
    listing = run_tool(root, "wasm-objdump", "-d", module)
    functions = re.split(r"^[0-9a-f]+ func\[\d+\]:", listing, flags=re.M)[1:]
    assert len(functions) == len(ops)
    return module.read_bytes(), functions


def fail(status, function, *args, **kwargs):
    try:
        function(*args, **kwargs)
    except VarchaError as err:
        assert err.status == status, (status, err)
        return err
    raise AssertionError((function, status))


def check_witness(op, profile, body, listing):
    row = re.search(rf"^\s*([0-9a-f]+): ([0-9a-f ]+)\|\s*{re.escape(op.name)}(?:\s|$)",
                    listing, re.M)
    assert row, (op, listing)
    offset = int(row[1], 16) - body.expression_offset
    wire = bytes.fromhex(row[2])
    assert body.expression[offset:offset+len(wire)] == wire
    candidates = [i for i in body.instructions() if i.ip == offset]
    i, = candidates
    _, operands = witness(op)
    assert (i.code, i.mnemonic, i.operands) == (op.code, op.name, operands), (op, i)
    assert i.available and i.bytes == i.replay() == i.encode() == wire
    assert i.advance == len(wire) and i.format().split()[0] == op.name
    assert Instruction.build(profile, op.code, *operands).encode() == wire
    for split in range(1, len(wire)):
        fail(Status.TRUNCATED, step, profile, wire[:split])
        more = fail(Status.MORE, step, profile, wire[:split], final_input=False)
        assert isinstance(more, NeedMore) and more.needed > 0
    if op.code == 1 or op.code >= 0x1a:
        inputs, result = CONTEXT.get(op.code, (op.inputs, op.result))
        assert (i.effects.pop, i.effects.push) == (len(inputs), int(bool(result))), (op, i)
    return wire


def node_check(cases):
    program = """
    const data = require('node:fs').readFileSync(0,'ascii').trim().split(/\\s+/)
    for (const hex of data)
        process.stdout.write(WebAssembly.validate(Buffer.from(hex, 'hex')) ? '1' : '0')
    """
    text = "\n".join(blob.hex() for _, blob, _ in cases)
    flags = subprocess.check_output(["node", "-e", program], input=text, text=True)
    assert len(flags) == len(cases)
    for (expected, _, label), value in zip(cases, flags):
        assert value == str(int(expected)), (label, value, expected)


def substitutions(op, inputs, expression, wire, mvp):
    """Replace one concrete input at a time, independently of decoded offsets."""
    constants = {
        "i32": b"\x41\0", "i64": b"\x42\0",
        "f32": b"\x43" + bytes(4), "f64": b"\x44" + bytes(8),
    }
    if not mvp:
        constants.update(funcref=b"\xd0\x70", externref=b"\xd0\x6f")
    values = [constants[t] for t in inputs]
    assert b"".join(values) + wire + b"\x0b" == expression
    for pos, original in enumerate(inputs):
        if op.code == 0x1a:  # drop accepts any type
            continue
        for ty, value in constants.items():
            if ty == original or op.code == 0xd1 and ty.endswith("ref"):
                continue
            yield b"".join([*values[:pos], value, *values[pos+1:], wire, b"\x0b"])
    if op.memory:
        # WABT emitted the largest valid exponent. Add one to the alignment
        # while keeping a structurally well-formed memarg.
        assert wire[1] == op.memory.bit_length() - 1
        yield b"".join(values) + wire[:1] + bytes([wire[1]+1]) + wire[2:] + b"\x0b"


def compare(root, work, ops, mvp, core):
    mode = "mvp" if ops is mvp else "core"
    p = Profile.named(Target.WASM, mode)
    raw, listing = compile_module(root, work, ops, ops is mvp)
    module = WasmModule.parse(raw, p)
    module.validate()
    assert len(module.bodies) == len(ops)
    cases = [(True, raw, mode)]
    split_count = fixed = 0
    for op, body, printed in zip(ops.values(), module.bodies, listing):
        wire = check_witness(op, p, body, printed)
        split_count += len(wire) - 1
        fixed += op.code == 1 or op.code >= 0x1a
        if op.code not in mvp:
            restricted = decode(Profile.named(Target.WASM, "mvp"), wire)
            assert not restricted.available and restricted.replay() == wire
            fail(Status.PROFILE, restricted.encode)
        # Insert a nop with the checked writer. The operator and all of its
        # immediate fields survive a complete code-section rewrite.
        changed = module.replace_checked(body.index, b"\x01" + body.expression)
        assert changed.bodies[body.index].expression == b"\x01" + body.expression
        cases.append((True, changed.data, (op.name, "nop")))
        if op.code < 0x1a:
            continue
        # Each non-control expression consists of the concrete input values,
        # the subject and end. Remove the inputs or violate the result shape.
        inputs, result = CONTEXT.get(op.code, (op.inputs, op.result))
        invalid = [body.expression[:-1] + (b"\x1a" if result else b"\x41\0") + b"\x0b"]
        if inputs:
            invalid.append(wire + b"\x0b")
        invalid.extend(substitutions(op, inputs, body.expression, wire, ops is mvp))
        for expression in invalid:
            try:
                module.replace_checked(body.index, expression)
            except WasmValidationError as err:
                assert err.diagnostic.replacement and err.diagnostic.function == body.index
            else:
                raise AssertionError((op, expression))
            changed = module.replace_expression(body.index, expression)
            assert changed.bodies[body.index].expression == expression
            cases.append((False, changed.data, (op.name, expression)))
    # Distinguish ordinary unassigned slots from known later proposals
    # and escape bytes. GC, SIMD and atomic subopcode spaces are separate.
    for n in range(256):
        if n not in core and n not in (8, 10, 0x12, 0x13, 0x14, 0x15, 0x1f,
                                       0xd3, 0xd4, 0xd5, 0xd6, 0xfb, 0xfc, 0xfd, 0xfe):
            fail(Status.UNSUPPORTED, decode, p, bytes([n]) + bytes(8))
        if (0xfc00 | n) not in core:
            sub = bytes([n]) if n < 128 else bytes([n, 1])
            fail(Status.UNSUPPORTED, decode, p, b"\xfc" + sub)
    for extra in ("0800", "0a", "1200", "130000", "1400", "1500", "1f4000",
                  "d3", "d4", "d500", "d600"):
        i = decode(p, bytes.fromhex(extra))
        assert not i.available
        fail(Status.PROFILE, i.encode)
    node_check(cases)
    accepted = sum(ok for ok, _, _ in cases)
    print(f"{mode}: {len(ops)} assigned, {fixed} fixed stack counts, {split_count} internal byte boundaries, "
          f"{accepted} accepted and {len(cases)-accepted} rejected modules matched Node")


def main() -> None:
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("references", type=Path)
    root = parser.parse_args().references.resolve(strict=True)
    mvp, core = inventory(root)
    for tool in ("wat2wasm", "wasm-objdump", "wasm-validate"):
        assert run_tool(root, tool, "--version").strip() == "1.0.39"
    print("Node", subprocess.check_output(["node", "--version"], text=True).strip())
    with tempfile.TemporaryDirectory(prefix="varcha-wasm-") as tmp:
        for ops in (mvp, core):
            compare(root, Path(tmp), ops, mvp, core)


if __name__ == "__main__":
    main()
