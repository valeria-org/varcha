"""Independent operator assembly and effects checks against wasm-tools 1.240.0.

Run with an installed varcha package and the pinned wast/src/core/expr.rs,
wasmparser/src/lib.rs and wasm-tools executable. Inputs are parse-only WAT
fragments, deliberately independent of module validation. Never execute them.
"""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import varcha as v

WAST = "a6a5cfdd6fe414f164767a80247e3a63f03b2c9a827cc2f79c0b5b233a2c843f"
PARSER = "cb83c8f77ceaa034d04609728925b1f83765d5647f05f11faae96d6bd19437b4"
FEATURES = {"mvp", "sign_extension", "saturating_float_to_int", "reference_types",
            "bulk_memory", "simd", "relaxed_simd", "tail_call", "threads", "gc",
            "function_references", "exceptions"}
O = v.Operand


def pinned(path, digest):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"{path} does not match wasm-tools v1.240.0 (use upstream LF files)")
    return raw.decode("utf-8")


def inventory(expr, parser):
    # Independent visitor declarations determine the operator set, feature
    # group and fixed arities. Use Wast's canonical text and argument types.
    wast = {m[1].lower(): (m[3], m[2] or "") for m in re.finditer(
        r'^        (\w+)(?:\((.+?)\))?\s*:\s*\[[^\]]*\]\s*:\s*"([^"]+)"', expr, re.M)}
    for group in re.finditer(r"^            @(\w+) \{\n(.*?)^            \}", parser, re.M | re.S):
        if group[1] not in FEATURES:
            continue
        for row in re.finditer(r"^                (\w+)\s*(?:\{[^}]*\})?\s*=> visit_\w+\s+"
                               r"\(arity ([^)]+)\)", group[2], re.M):
            key = row[1].lower()
            # Multi-result select has the same wire opcode as typed select.
            # Core validation requires exactly one type.
            if key == "typedselectmulti":
                continue
            text_key = re.sub("(nonnull|nullable)$", "", key) if key.startswith(("refcast", "reftest")) else key
            name, arg = wast["select" if key == "typedselect" else text_key]
            arity = None if row[2] == "custom" else tuple(map(int, row[2].split(" -> ")))
            yield group[1], key, name, arg.split("<")[0], arg, arity


def uleb(x):
    return bytes([x]) if x < 128 else bytes([128 | x & 127]) + uleb(x >> 7)


def sample(row, second):
    """WAT and independent split operands. Two witnesses vary immediate values."""
    _, key, name, kind, arg, _ = row
    a, b = (131, 259) if second else (2, 3)
    idx, imm, depth = O.index, O.imm, O.depth
    label, other = ("$inner", "$outer") if second else ("$outer", "$inner")
    d = int(not second)
    if name in ("br", "br_if", "br_on_null", "br_on_non_null"):
        return label, (depth(d),)
    if name == "br_table":
        return f"{label} {other} {label}", (O.raw(bytes((d, 1-d))), depth(d))
    if name == "try_table":
        return (f"(catch {a} {label}) (catch_all_ref {other})",
                (O.signed(-64), O.raw(b"\0" + uleb(a) + bytes((d, 3, 1-d)))))
    if name in ("br_on_cast", "br_on_cast_fail"):
        return (f"{label} (ref null any) (ref {a})", (imm(1), depth(d), imm(0x6e), idx(a)))
    if name in ("ref.test", "ref.cast"):
        null = "null " if key.endswith("nullable") else ""
        return f"(ref {null}{a})", (idx(a),)
    if name == "ref.null":
        return str(a), (idx(a),)
    if name in ("call_indirect", "return_call_indirect"):
        return f"{b} (type {a})", (idx(a), idx(b))
    if name in ("block", "loop", "if"):
        return ("(result i32)", (O.signed(-1),)) if second else ("", (O.signed(-64),))
    if key == "typedselect":
        return ("(result i32)", (O.raw(b"\x7f"),)) if second else ("(result i64)", (O.raw(b"\x7e"),))
    if name in ("memory.init", "table.init"):
        return f"{b} {a}", (idx(a), idx(b))
    if name == "array.new_fixed":
        return f"{a} {b}", (idx(a), imm(b))
    if kind in {"StructAccess", "ArrayNewData", "ArrayNewElem", "ArrayInit", "ArrayCopy",
                "TableCopy", "MemoryCopy"}:
        return f"{a} {b}", (idx(a), idx(b))
    if kind in {"Index", "MemoryArg", "TableArg", "ArrayFill"}:
        return str(a), (idx(a),)
    if kind in {"MemArg", "LoadOrStoreLane"}:
        width = int(re.search(r"<(\d+)>", arg)[1])
        align = width.bit_length() - 1
        args = (imm(align), idx(a), imm(b))
        text = f"{a} offset={b} align={width}"
        if kind == "LoadOrStoreLane":
            return f"{text} {int(second)}", args + (imm(int(second)),)
        return text, args
    if kind == "LaneArg":
        return str(int(second)), (imm(int(second)),)
    if kind == "V128Const":
        return f"i32x4 {a} 1 2 -1", (O.raw(struct.pack("<4i", a, 1, 2, -1)),)
    if kind == "I8x16Shuffle":
        lanes = bytes(range(16, 32) if second else range(16))
        return " ".join(map(str, lanes)), (O.raw(lanes),)
    if kind in {"i32", "i64"}:
        return str(-a), (O.signed(-a),)
    if kind in {"F32", "F64"}:
        value = -a - .5
        raw = struct.pack("<f" if kind == "F32" else "<d", value)
        return str(value), (imm(int.from_bytes(raw, "little")),)
    assert kind in {"", "Option", "SelectTypes"}, row
    return "", ()


def function(name, text):
    # Labeled nested frames exercise lexical resolution in the assembler.
    middle = f"{name} {text}"
    if name in ("block", "if", "loop", "try_table"):
        middle += " end"
    elif name == "else":
        middle = "if else end"
    elif name == "end":
        middle = "block end"
    return f"(func block $outer loop $inner {middle} end end)"


def number(data, pos):
    n = 0
    for shift in range(0, 35, 7):
        byte = data[pos]
        pos += 1
        n |= (byte & 127) << shift
        if byte < 128:
            return n, pos
    raise ValueError("invalid u32")


def fragments(exe, rows, second):
    inputs = [sample(row, second) for row in rows]
    funcs = [function(row[2], args[0]) for row, args in zip(rows, inputs, strict=True)]
    with tempfile.TemporaryDirectory() as d:
        src, dst = Path(d)/"operators.wat", Path(d)/"operators.wasm"
        src.write_text("(module\n" + "\n".join(funcs) + "\n)", encoding="ascii")
        subprocess.run([exe, "parse", src, "-o", dst], check=True)
        data = dst.read_bytes()
    # Read section and body extents independently of Varcha.
    pos = 8
    while data[pos] != 10:
        size, pos = number(data, pos+1)
        pos += size
    length, pos = number(data, pos+1)
    end = pos+length
    count, pos = number(data, pos)
    assert count == len(rows)
    for row, (_, operands) in zip(rows, inputs, strict=True):
        length, pos = number(data, pos)
        body, pos = data[pos:pos+length], pos+length
        assert body[:5] == b"\0\x02\x40\x03\x40" and body[-3:] == b"\x0b"*3
        name = row[2]
        prefix = 7 if name in ("else", "end") else 5
        suffix = 4 if name in ("if", "else", "block", "loop", "try_table") else 3
        wire = body[prefix:-suffix]
        op = wire[0]
        if op in (0xfb, 0xfc, 0xfd, 0xfe):
            sub, _ = number(wire, 1)
            op = op << (16 if sub >= 256 else 8) | sub
        yield op, wire, operands
    assert pos == end


def shape(row):
    """Roles independent of the product inventory, using Wast immediate types."""
    _, key, name, kind, arg, _ = row
    root = name.split(".")[0]
    if kind == "Index":
        if name.startswith("br"):
            return "DEPTH"
        if name in {"call", "return_call", "ref.func"}:
            return "FUNCTION"
        if name == "throw":
            return "TAG"
        if root in {"data", "local", "global"}:
            return root.upper()
        return "ELEMENT" if root == "elem" else "TYPE"
    if kind in {"MemArg", "LoadOrStoreLane"}:
        return "ALIGNMENT MEMORY OFFSET" + (" LANE" if kind != "MemArg" else "")
    if kind == "Box":
        if "BrOnCast" in arg:
            return "CAST_FLAGS DEPTH HEAP HEAP"
        return "TYPE TABLE" if "CallIndirect" in arg else "BLOCK"
    return {
        "TableArg": "TABLE", "MemoryArg": "MEMORY", "StructAccess": "TYPE FIELD",
        "ArrayInit": "TYPE DATA" if name.endswith("data") else "TYPE ELEMENT",
        "ArrayNewData": "TYPE DATA", "ArrayNewElem": "TYPE ELEMENT", "ArrayFill": "TYPE",
        "ArrayNewFixed": "TYPE COUNT", "ArrayCopy": "TYPE TYPE", "MemoryInit": "DATA MEMORY",
        "MemoryCopy": "MEMORY MEMORY", "TableInit": "ELEMENT TABLE", "TableCopy": "TABLE TABLE",
        "LaneArg": "LANE", "V128Const": "VECTOR", "I8x16Shuffle": "SHUFFLE",
        "BrTableIndices": "DEPTHS DEPTH", "SelectTypes": "VALUE_TYPE" if key == "typedselect" else "",
        "HeapType": "HEAP", "RefTest": "HEAP", "RefCast": "HEAP", "TryTable": "BLOCK CATCHES",
        "i32": "INTEGER", "i64": "INTEGER", "F32": "FLOAT_BITS", "F64": "FLOAT_BITS",
        "Option": "", "": "",
    }[kind]


def effects(row, args):
    # wasmparser marks 23 operators custom. No declarations are attached
    # here, so check only the parts determined by these exact immediates.
    if row[-1] is not None:
        return row[-1]
    name = row[2]
    if name in {"block", "loop", "if", "try_table"}:
        return int(name == "if"), 0
    if name == "array.new_fixed":
        return args[1].value, 1
    if name == "struct.new":
        return None, 1
    if name == "throw":
        return None, 0
    if name.startswith("br_on_"):
        return 1, None
    return None, None


def flow(name):
    if name.startswith("br_on_") or name in {"br_if", "if"}:
        return v.Flow.CONDITIONAL
    if name in {"br", "br_table", "else"}:
        return v.Flow.BRANCH
    if name.startswith("return"):
        return v.Flow.RETURN
    if name.startswith("call"):
        return v.Flow.CALL
    if name.startswith("throw"):
        return v.Flow.INDIRECT
    return v.Flow.TRAP if name == "unreachable" else v.Flow.NEXT


def reject(status, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except v.VarchaError as err:
        assert err.status == status, (status, err.status, args)
        return
    raise AssertionError((status, args))


def compare(rows, first, second):
    core = v.Profile(v.Target.WASM, 2, 503)
    full = v.Profile(v.Target.WASM, 2, 511)
    mvp = v.Profile.named(v.Target.WASM, "mvp")
    default = v.Profile.named(v.Target.WASM, "core")
    ids = {case[0] for case in first}
    assert len(ids) == len(rows) == 566
    catalog = {o.code: o for o in v.wasm_operators(full)}
    assert set(catalog) == ids
    for p, groups in ((mvp, {"mvp"}), (default, {"mvp", "simd", "reference_types",
                          "sign_extension", "saturating_float_to_int", "bulk_memory"}),
                      (core, FEATURES-{"threads"}), (full, FEATURES)):
        selected = {c[0] for c, row in zip(first, rows, strict=True) if row[0] in groups}
        assert selected == {o.code for o in v.wasm_operators(p) if o.available}
    output = [[], []]
    stats = Counter()
    for row, left, right in zip(rows, first, second, strict=True):
        code = left[0]
        op = catalog[code]
        name = row[2]
        assert right[0] == code and op.mnemonic == name, row
        assert [x.name for x in op.arguments] == shape(row).split(), (row, op)
        assert op.max_align == (left[2][0].value if "ALIGNMENT" in shape(row) else None)
        if op.lanes:
            if "SHUFFLE" in shape(row):
                assert op.lanes == 32
            elif "Mem" in row[4] or "LoadOrStoreLane" in row[4]:
                assert op.lanes == 16 // (1 << op.max_align)
            else:
                assert op.lanes == int(re.search(r"x(\d+)", name)[1])
        pin = code if name in {"ref.test", "ref.cast"} else None
        if pin:
            reject(v.Status.CONTEXT, v.wasm_select, full, name, *left[2])
        reject(v.Status.OPERAND, op.select, *left[2], O.imm(1))
        if row[0] != "mvp":
            reject(v.Status.PROFILE, v.wasm_select, mvp, name, *left[2], code=code)
            stats["disabled"] += 1
        if row[-1] is not None:
            stats["fixed"] += 1
        for n, (_, wire, args) in enumerate((left, right)):
            actual = v.decode(full, wire)
            built = v.wasm_select(full, name, *args, code=pin)
            assert actual.replay() == actual.encode() == built.encode() == op.select(*args).encode() == wire, row
            assert actual.operands == args == built.operands, (row, args, actual)
            assert built.bytes == b"" and actual.code == built.code == code
            assert built.advance == actual.advance == len(wire) and actual.available
            assert actual.render() == built.render() and built.render().tokens
            assert actual.flow == built.flow == flow(name) and actual.effects == built.effects, row
            assert (built.effects.reads, built.effects.writes) == ((1 << len(args))-1, 0)
            assert (built.effects.pop, built.effects.push) == effects(row, args), row
            output[n].append(built)
            if n:
                edited = v.decode(full, left[1]).edit(operands=args)
                assert edited.encode() == wire and edited.bytes == left[1]
                assert edited.normalized().effects == built.effects
                stats["changed"] += left[1] != wire
                # Construct a sparse remapping from independent index roles.
                # Field ordinals, branch labels and vector offsets must stay
                # unchanged even when their numeric values coincide with IDs.
                changes = {}
                expected = list(left[2])
                for j, role in enumerate(shape(row).split()):
                    source = left[2][j]
                    if source.kind == v.Kind.INDEX and role != "FIELD":
                        space = v.WasmSpace.TYPE if role == "HEAP" else v.WasmSpace[role]
                        changes[space, source.value] = args[j].value
                        expected[j] = args[j]
                if name == "try_table":
                    changes[v.WasmSpace.TAG, 2] = 131
                    expected[1] = O.raw(b"\0" + uleb(131) + b"\1\3\0")
                if changes:
                    remapped = v.decode(full, left[1]).wasm_remap(changes)
                    assert remapped.operands == tuple(expected), row
                    assert remapped.encode() == op.select(*expected).encode(), row
                    stats["remapped"] += 1
            if name in {"br_table", "try_table", "br", "br_if"} or name.startswith("br_on_"):
                refs = [10, 20, 10] if not n else [20, 10, 20]
                count = 3 if name == "br_table" else 2 if name == "try_table" else 1
                other = built.with_wasm_depths([0]*count)
                assert other.with_wasm_labels([99, 10, 20], refs[:count]).encode() == wire
                stats["labels"] += 1
        stats["witnesses"] += 2
    packed = v.assemble([v.Block(0, output[0]), v.Block(0x10000, output[1])])
    assert packed.data == b"".join(wire for _, wire, _ in first + second)
    assert len(packed.mappings) == len(rows)*2
    assert all(m.source_ip is None and not m.source_len for m in packed.mappings)
    assert stats["witnesses"] == 1132 and stats["fixed"] == 543
    print(dict(stats))


def main():
    if not __debug__:
        raise RuntimeError("run without -O so assertions are enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wasm_tools", type=Path)
    parser.add_argument("expr", type=Path)
    parser.add_argument("lib", type=Path)
    args = parser.parse_args()
    version = subprocess.check_output([args.wasm_tools, "--version"], text=True).split()
    if version[:2] != ["wasm-tools", "1.240.0"]:
        raise ValueError(version)
    rows = list(inventory(pinned(args.expr, WAST), pinned(args.lib, PARSER)))
    print(Counter(r[0] for r in rows))
    compare(rows, list(fragments(args.wasm_tools, rows, False)),
            list(fragments(args.wasm_tools, rows, True)))


if __name__ == "__main__":
    main()
