"""Cross-check AARCHMRS build 751 A64 non-SYS alias children against LLVM MC 21.1.

The assembly examples are stated explicitly in the checker. The JSON is used only to identify rows,
check parent bit diagrams and classify preferred versus assembly-only aliases.
No Arm instruction is executed.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

import varcha as v
from varcha import Profile, Target, TokenRole, decode, profile_extensions, profile_options

DIGEST = "d4664a2ee00f684dcedee32e30b9891bc8fd962a03ca25d2498dd307a704cbe6"


def samples():
    # 1..33. Use distinct registers except where the alias ties them.
    yield "mov z1.d, z2.d"
    for name in ("orn", "eon", "bic"):
        yield f"{name} z1.s, z1.s, #0xf"
    yield "mov z1.s, #0x00ff00ff"
    yield "mov z1.s, p2/z, #5"
    yield "fmov z1.s, p2/m, #0.0"
    yield "mov z1.s, p2/m, #-5"
    yield "fmov z1.s, p2/m, #1.5"
    yield "mov z1.s, s2"
    yield "mov z1.s, z2.s[3]"
    yield "mov z1.s, w2"
    yield "mov z1.s, p2/m, s3"
    yield "mov z1.s, p2/m, w3"
    yield "mov z1.s, p2/m, z3.s"
    for name in ("cmpls", "cmple", "cmplo", "cmplt"):
        yield f"{name} p1.s, p2/z, z3.s, z4.s"
    yield "mov p1.b, p2/z, p3.b"
    yield "mov p1.b, p3.b"
    yield "not p1.b, p2/z, p3.b"
    yield "mov p1.b, p2/m, p3.b"
    yield "movs p1.b, p2/z, p3.b"
    yield "movs p1.b, p3.b"
    yield "nots p1.b, p2/z, p3.b"
    yield "fmov z1.s, #0.0"
    yield "mov z1.s, #-5"
    yield "fmov z1.s, #1.5"
    for name in ("fcmle", "facle", "faclt", "fcmlt"):
        yield f"{name} p1.s, p2/z, z3.s, z4.s"

    # 34..63. SME slice, multiple-vector slice and array transfers.
    for reverse in [False, True]:
        for suffix in "bhsdq":
            tile, vector = f"za0h.{suffix}[w12, 0]", f"z3.{suffix}"
            dst, src = (vector, tile) if reverse else (tile, vector)
            yield f"mov {dst}, p2/m, {src}"
        for count in (2, 4):
            for suffix in "bhsd":
                tile = f"za0v.{suffix}[w13, 0:{count - 1}]"
                group = f"{{ z4.{suffix}-z{3 + count}.{suffix} }}"
                dst, src = (group, tile) if reverse else (tile, group)
                yield f"mov {dst}, {src}"
        for count in (2, 4):
            array = f"za.d[w8, 1, vgx{count}]"
            group = f"{{ z4.d-z{3 + count}.d }}"
            dst, src = (group, array) if reverse else (array, group)
            yield f"mov {dst}, {src}"

    # 64..106. Use logical bitmasks that cannot be represented by MOVZ/MOVN.
    for r in "wx":
        yield f"ror {r}1, {r}2, #13"
    for r, sp in [("w", "wsp"), ("x", "sp")]:
        yield f"mov {r}1, {sp}"
        yield f"cmn {r}2, #123"
        yield f"cmp {r}2, #123"
    for r, mask in [("w", "0x00ff00ff"), ("x", "0x00ff00ff00ff00ff")]:
        yield f"mov {r}1, #{mask}"
        yield f"tst {r}2, #{mask}"
    for r in "wx":
        yield f"mov {r}1, #-4661"
        yield f"mov {r}1, #4660"
    for r in "wx":
        pair = f"{r}1, {r}2"
        yield f"sbfiz {pair}, #5, #9"
        yield f"asr {pair}, #9"
        if r == "x":
            yield "sxtw x1, w2"
        yield f"sbfx {pair}, #5, #9"
        yield f"sxth {r}1, w2"
        yield f"sxtb {r}1, w2"
        yield f"bfxil {pair}, #5, #9"
        yield f"bfi {pair}, #5, #9"
        yield f"bfc {r}1, #5, #9"
        yield f"ubfiz {pair}, #5, #9"
        if r == "w":
            yield "uxtb w1, w2"
        yield f"ubfx {pair}, #5, #9"
        if r == "w":
            yield "uxth w1, w2"
        yield f"lsr {pair}, #9"
        yield f"lsl {pair}, #9"

    # 107..118. 119..141 are SYS, SYSL and SYSP, outside this check.
    for size in "bh":
        for cond in ("lt", "le", "lo", "ls"):
            yield f"cb{size}{cond} w1, w2, #8"
    yield from ("pssbb", "ssbb", "smstart za", "smstop sm")
    # 142..157 are accepted assembler aliases, never preferred.
    for r in "wx":
        for cond in ("lt", "le", "lo", "ls"):
            yield f"cb{cond} {r}1, {r}2, #8"
    for r in "wx":
        for cond in ("ge", "le", "hs", "ls"):
            yield f"cb{cond} {r}1, #7, #8"

    # 158..233. Destination ZR on relaxed / release unprivileged and LSE forms.
    for r in "wx":
        for order in ["", "l"]:
            for operation in ("add", "clr", "set"):
                yield f"stt{operation}{order} {r}1, [x2]"
    for r, size in [("w", "b"), ("w", "h"), ("w", ""), ("x", "")]:
        for order in ["", "l"]:
            for operation in ("add", "clr", "eor", "set", "smax", "smin", "umax", "umin"):
                yield f"st{operation}{order}{size} {r}1, [x2]"

    # 234..283. Scalar register operations, including extended operands.
    for r in "wx":
        for op in ("lsl", "lsr", "asr", "ror"):
            yield f"{op} {r}1, {r}2, {r}3"
    yield "cmpp x1, x2"
    yield "rev64 x1, x2"
    for r in "wx":
        yield f"mov {r}1, {r}2"
        yield f"mvn {r}1, {r}2, ror #3"
        yield f"tst {r}1, {r}2, lsl #3"
    for r in "wx":
        for op in ("cmn", "neg", "negs", "cmp"):
            yield f"{op} {r}1, {r}2, asr #3"
    for r in "wx":
        for op in ("cmn", "cmp"):
            yield f"{op} {r}1, w2, sxth #3"
    for r in "wx":
        for op in ("ngc", "ngcs"):
            yield f"{op} {r}1, {r}2"
    for r in "wx":
        for op in ("cset", "cinc", "csetm", "cinv", "cneg"):
            regs = f"{r}1" if op in ("cset", "csetm") else f"{r}1, {r}2"
            yield f"{op} {regs}, ne"
    for r in "wx":
        for op in ("mul", "mneg"):
            yield f"{op} {r}1, {r}2, {r}3"
    for op in ("smull", "smnegl", "umull", "umnegl"):
        yield f"{op} x1, w2, w3"

    # 284..292. AdvSIMD copies, logic and widening shifts.
    yield "mov h1, v2.h[3]"
    yield "mov w1, v2.s[3]"
    yield "mov v1.s[2], w2"
    yield "mov x1, v2.d[1]"
    yield "mov v1.h[2], v2.h[3]"
    yield "mvn v1.16b, v2.16b"
    yield "mov v1.16b, v2.16b"
    yield "sxtl v1.8h, v2.8b"
    yield "uxtl v1.8h, v2.8b"


def inventory(node):
    if node["_type"] == "Instruction.Instruction":
        for alias in node["children"]:
            assert alias["_type"] == "Instruction.InstructionAlias"
            yield node, alias
    else:
        for child in node["children"]:
            yield from inventory(child)


def profile():
    excluded = {"big-endian", "no-fp", "no-asimd", "m-profile", "mve",
                "apple-m1-sys", "apple-amx", "dsp", "m-fp", "m-fp64"}
    bits = sum(bit for name, bit in profile_options(Target.ARM).items() if name not in excluded)
    return Profile(Target.ARM, 64, bits, extensions=sum(profile_extensions(Target.ARM).values()))


def mc(lines, disassemble=False):
    mode = "-disassemble" if disassemble else "-show-encoding"
    run = subprocess.run(["llvm-mc", "-triple=aarch64", "-mattr=+all", mode], text=True,
                         input="\n".join(lines) + "\n", capture_output=True)
    if run.returncode or run.stderr:
        raise ValueError(run.stderr)
    if disassemble:
        result = [s.strip() for s in run.stdout.splitlines() if s.strip() and not s.startswith(".")]
    else:
        result = [bytes(int(b, 16) for b in match.split(","))
                  for match in re.findall(r"encoding: \[([^\]]+)\]", run.stdout)]
    assert len(result) == len(lines), (len(result), len(lines))
    return result

def matches(pattern, value):
    return len(pattern) == len(value) and all(a == "x" or a == b for a, b in zip(pattern, value))


def diagram(node, word):
    encoding = node["encoding"]
    assert encoding["width"] == 32
    fields, covered = {}, 0
    for field in encoding["values"]:
        start, width = field["range"]["start"], field["range"]["width"]
        mask = ((1 << width) - 1) << start
        assert not covered & mask
        covered |= mask
        actual = format((word & mask) >> start, f"0{width}b")
        assert matches(field["value"]["value"].strip("'"), actual), (node["name"], field, actual)
        if "name" in field:
            fields[field["name"]] = actual
    assert covered == 0xffffffff
    return fields


def function(name, args):
    """Only implement helpers reached by these witnesses. Reject new inputs."""
    if name == "UInt":
        return int(args[0], 2)
    if name == "IsZero":
        return "1" not in args[0]
    if name == "IsOnes":
        return "0" not in args[0]
    if name == "BitCount":
        return args[0].count("1")
    if name == "BFXPreferred":
        sf, unsigned, s, r = (int(value, 2) for value in args)
        if s < r or s == (63 if sf else 31):
            return False
        if r == 0 and ((not sf and s in (7, 15)) or (sf and not unsigned and s in (7, 15, 31))):
            return False
        return True
    if name == "MoveWidePreferred":
        # Rows 72 and 74 use 0x00ff repeated. Neither the value nor its
        # complement fits a single 16-bit field of Wd or Xd.
        sf, n, s, r = args
        assert sf in ("0", "1") and (n, s, r) == ("0", "100111", "000000")
        return False
    if name == "SVEMoveMaskPreferred":
        # Row 5 encodes a 16-bit element with value +255. Neither signed
        # imm8 nor signed imm8 shifted left by 8 represents this element.
        assert args == ["0000000100111"]
        return True
    raise AssertionError(name)


def value(expr, fields):
    """Read the fixed subset of ASL conditions in the 269 alias records."""
    def read(x):
        return value(x, fields)

    kind = expr["_type"]
    if kind == "AST.Identifier":
        return fields[expr["value"]]
    if kind == "Values.Value":
        return expr["value"].strip("'")
    if kind in ("AST.Bool", "AST.Integer"):
        return expr["value"]
    if kind == "AST.Function":
        if expr["name"] == "IsFeatureImplemented":
            # Use the same feature-rich A64 profile as the instruction check.
            feature = expr["arguments"][0]["value"]
            assert feature in {"FEAT_SVE", "FEAT_SME", "FEAT_SME2", "FEAT_AdvSIMD",
                               "FEAT_ASMv8p2", "FEAT_CMPBR", "FEAT_LSE", "FEAT_LSUI", "FEAT_MTE"}
            return True
        return function(expr["name"], [read(a) for a in expr["arguments"]])
    if kind == "AST.SquareOp":
        return read(expr["var"])[-1 - read(expr["arguments"][0])]
    if kind == "AST.Set":
        return [read(v) for v in expr["values"]]
    if kind == "AST.UnaryOp":
        assert expr["op"] == "!"
        return not read(expr["expr"])
    assert kind == "AST.BinaryOp", kind
    a, b, op = read(expr["left"]), read(expr["right"]), expr["op"]
    if op in ("==", "!="):
        equal = matches(b, a) if isinstance(a, str) else a == b
        return equal if op == "==" else not equal
    if op == "IN":
        return any(matches(pattern, a) for pattern in b)
    if op in ("::", "+"):
        return a + b
    if op == "&&":
        return a and b
    if op == "||":
        return a or b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    if op == "<":
        return a < b
    raise AssertionError(expr)


def mnemonic(record):
    first = record["assembly"]["symbols"][0]
    assert first["_type"] == "Instruction.Symbols.Literal"
    return first["value"].lower()


def normalize(text):
    text = text.partition("//")[0]
    text = re.sub(r"0x[0-9a-f]+", lambda m: str(int(m[0], 16)), text)
    # Disassembly at IP zero reports the branch displacement as the target.
    if text.strip().startswith("cb"):
        text = re.sub(r"#8\s*$", "8", text)
    return "".join(text.split())


def slots(j, count, aliases):
    """Original operand numbers in display order for these specific examples.

    The omitted shift is zero on the immediate, MOVN/MOVZ and unshifted
    register copies. An INS destination lane precedes the source register.
    """
    if j in (286, 288):
        return (0, 2, 1, 3)[:count]
    if 76 <= j <= 79:
        return (0, 1)
    if 66 <= j <= 71:
        if not aliases:
            return (0, 1, 2)
        return (0, 1) if j in (66, 69) else (1, 2)
    if j in (244, 247):
        return (0, 2) if aliases else (0, 1, 2)
    if not aliases:
        return tuple(range(count))
    if j in (1, 10, 83, 84, 89, 91, 96, 98, 99, 290, 291, 292):
        return (0, 1)
    if j in (15, 20, 22, 23, 24, 26, 81, 92, 93, 95, 105, 106) or 276 <= j <= 283:
        return (0, 1, 2)
    if j in (21, 25, 72, 74) or 158 <= j <= 233 or 262 <= j <= 265:
        return (0, 2)
    if j in (64, 65):
        return (0, 1, 3)
    if j in (73, 75, 242):
        return (1, 2)
    if j in (87, 102):
        return (0, 2, 3)
    if j in (115, 116):
        return ()
    if j in (245, 248, 251, 252, 255, 256):
        return (0, 2, 3, 4)
    if j in (246, 249, 250, 253, 254, 257, 258, 259, 260, 261):
        return (1, 2, 3, 4)
    if 266 <= j <= 275:
        return (0,) if j in (266, 268, 271, 273) else (0, 1)
    return tuple(range(count))


def reading(j, i, aliases):
    shown = i.render(aliases=aliases)
    assert "".join(t.text for t in shown.tokens) == shown.text
    data = {TokenRole.REGISTER, TokenRole.ADDRESS, TokenRole.IMMEDIATE, TokenRole.INDEX,
            TokenRole.SCALE, TokenRole.DISPLACEMENT}
    for t in shown.tokens:
        if t.role in data:
            assert t.operand is not None, (shown.text, t)
        if t.operand is not None:
            assert 0 <= t.operand < len(i.operands), (shown.text, t)
    # A list or matrix slice may use more than one token for the same field.
    seen = tuple(dict.fromkeys(t.operand for t in shown.tokens if t.operand is not None
                               and t.role not in (TokenRole.SPACE, TokenRole.PUNCTUATION)))
    assert seen == slots(j, len(i.operands), aliases), (j, shown.text, seen)
    return shown.text


def simd_sample(p, j, line, raw):
    # The selector takes explicit vector views with the destination and
    # source lane numbers following both registers.
    f = v.ArmFpView
    cases = [
        ("mov", f.H.reg(1), f.V8H.reg(2), 3),
        ("mov", v.arm_w(1), f.V4S.reg(2), 3),
        ("mov", f.V4S.reg(1), v.arm_w(2), 2),
        ("mov", v.arm_x(1), f.V2D.reg(2), 1),
        ("mov", f.V8H.reg(1), f.V8H.reg(2), 2, 3),
        ("mvn", f.V16B.reg(1), f.V16B.reg(2)),
        ("mov", f.V16B.reg(1), f.V16B.reg(2)),
        ("sxtl", f.V8H.reg(1), f.V8B.reg(2)),
        ("uxtl", f.V8H.reg(1), f.V8B.reg(2)),
    ]
    name, *args = cases[j - 284]
    result = v.arm_select(name, *args, profile=p)
    assert name == line.split()[0] and not result.bytes and result.encode() == raw, (line, result)


def simd_checks(p):
    # Source-level controls independent of the family reconstruction pass.
    f = v.ArmFpView
    w, x = v.arm_w, v.arm_x
    rows = [
        ("movi v1.2d, #0xff0000ff0000ffff", f.V2D.reg(1), 0xff0000ff0000ffff),
        ("movi v1.4s, #18, lsl #24", f.V4S.reg(1), 18, 24),
        ("mvni v1.8h, #42, lsl #8", f.V8H.reg(1), 42, 8),
        ("bic v1.2s, #239", f.V2S.reg(1), 239),
        ("shl v1.16b, v2.16b, #7", f.V16B.reg(1), f.V16B.reg(2), 7),
        ("dup v1.4s, v2.s[3]", f.V4S.reg(1), f.V4S.reg(2), 3),
        ("uzp1 v1.4s, v2.4s, v3.4s", f.V4S.reg(1), f.V4S.reg(2), f.V4S.reg(3)),
        ("add v1.16b, v2.16b, v3.16b", f.V16B.reg(1), f.V16B.reg(2), f.V16B.reg(3)),
        ("add w1, w2, w3", w(1), w(2), w(3)),
        ("fadd s1, s2, s3", f.S.reg(1), f.S.reg(2), f.S.reg(3)),
        ("fadd v1.8h, v2.8h, v3.8h", f.V8H.reg(1), f.V8H.reg(2), f.V8H.reg(3)),
        ("fmla s1, s2, v3.s[3]", f.S.reg(1), f.S.reg(2), f.V4S.reg(3), 3),
        ("fmov v1.2d, #1.0", f.V2D.reg(1), f.D.constant(1.0)),
        ("fmov v1.d[1], x2", f.V2D.reg(1), x(2), 1),
        ("pmull v1.8h, v2.8b, v3.8b", f.V8H.reg(1), f.V8B.reg(2), f.V8B.reg(3)),
        ("pmull2 v1.8h, v2.16b, v3.16b", f.V8H.reg(1), f.V16B.reg(2), f.V16B.reg(3)),
        ("pmull v1.1q, v2.1d, v3.1d", f.V1Q.reg(1), f.V1D.reg(2), f.V1D.reg(3)),
        ("pmull2 v1.1q, v2.2d, v3.2d", f.V1Q.reg(1), f.V2D.reg(2), f.V2D.reg(3)),
        ("ld1r {v1.4s}, [x2]", f.V4S.reg(1), 1, v.Memory(base=34, width=32)),
    ]
    logical = ("and", "ands", "orr", "orn", "eor", "eon", "bic", "bics")
    for suffix, reg in (("x", x), ("w", w)):
        rows.extend((f"{op} {suffix}1, {suffix}2, {suffix}3", reg(1), reg(2), reg(3)) for op in logical)
    for (line, *args), raw in zip(rows, mc([row[0] for row in rows]), strict=True):
        result = v.arm_select(line.split()[0], *args, profile=p)
        assert not result.bytes and result.encode() == raw, (line, result)
    print(f"Advanced SIMD selection 9 aliases and {len(rows)} SIMD/GPR controls match LLVM")


def store_sample(p, line, raw):
    name, src, addr = line.split()
    assert src in ("x1,", "w1,") and addr == "[x2]"
    data = v.arm_x(1) if src == "x1," else v.arm_w(1)
    bits = 64 if src == "x1," else 32
    if name.endswith(("b", "h")):
        assert src == "w1,"
        bits = 8 if name.endswith("b") else 16
    result = v.arm_select(name, data, v.Memory(base=34, width=bits), profile=p)
    assert not result.bytes and result.encode() == raw, (line, raw.hex(), result)


def scalar_request(p, line):
    # Parse only the hand-authored scalar samples, without using decoded IDs,
    # fields, formatter text or any other information from the decoder.
    name, tail = line.split(" ", 1)
    args, condition = [], None
    for s in tail.split(", "):
        if s in ("sp", "wsp"):
            args.append(v.arm_sp() if s == "sp" else v.arm_wsp())
        elif s[0] in "xw":
            index = 31 if s[1:] == "zr" else int(s[1:])
            args.append((v.arm_w if s[0] == "w" else v.arm_x)(index))
        elif s.startswith("#"):
            n = int(s[1:], 0)
            args.append(v.Operand.signed(n) if n < 0 else v.Operand.imm(n))
        elif s == "ne":
            condition = 1
        else:
            kind, amount = s.split(" #")
            code = {"lsl": 0, "asr": 2, "ror": 3, "sxth": 5}[kind]
            args.extend((v.Operand.imm(code), v.Operand.imm(int(amount))))
    return v.arm_select(name, *args, condition=condition, profile=p)


def expect_rejection(p, line, status):
    try:
        scalar_request(p, line)
    except v.VarchaError as error:
        assert error.status == status, (line, status, error)
    else:
        raise AssertionError(f"accepted {line}")


def scalar_sample(p, j, line, raw):
    if j in (250, 253):
        # Numeric kind 2 can mean ASR or UXTW. Require a caller choice.
        expect_rejection(p, line, v.Status.CONTEXT)
        base = 0x2b000000 if j == 250 else 0x6b000000
        forms = v.arm_integer_forms()
        args = (v.arm_w(31), v.arm_w(1), v.arm_w(2), v.Operand.imm(2), v.Operand.imm(3))
        assert forms[base].make(p, *args).encode() == raw
        extended = forms[base | 0x00200000].make(p, *args).encode()
        assert extended != raw and mc([line.replace("asr", "uxtw")]) == [extended]
        return "ambiguous"
    result = scalar_request(p, line)
    assert not result.bytes and result.encode() == raw, (line, raw.hex(), result)
    return "unique"


def bitmasks(bits):
    # All rotations of a nonempty, non-full run of ones within each
    # power-of-two element, replicated across the requested width.
    period = 2
    while period <= bits:
        low = (1 << period) - 1
        repeat = ((1 << bits) - 1) // low
        for count in range(1, period):
            run = (1 << count) - 1
            for shift in range(period):
                yield ((run << shift | run >> (period - shift)) & low) * repeat
        period *= 2


def check_mov(p):
    lines = ["mov sp, sp", "mov wsp, wsp", "mov sp, x0", "mov wsp, w0", "mov xzr, xzr",
             "mov wzr, wzr", "mov xzr, #0", "mov wzr, #-1", "mov x1, #0x1234000000000000",
             "mov w1, #-2147483648", "mov w1, #0xffffffff", "mov x1, #-131073"]
    for bits, regs, total in ((32, ("w1", "wsp"), 1302), (64, ("x1", "sp"), 5334)):
        masks = list(bitmasks(bits))
        assert len(set(masks)) == len(masks) == total
        lines.extend(f"mov {reg}, #{n:#x}" for reg in regs for n in masks)
    for line, raw in zip(lines, mc(lines), strict=True):
        result = scalar_request(p, line)
        assert not result.bytes and result.encode() == raw, (line, raw.hex(), result)

    invalid = ["mov sp, xzr", "mov xzr, sp", "mov wsp, wzr", "mov wzr, wsp",
               "mov x0, w1", "mov w0, x1", "mov xzr, #0x00ff00ff00ff00ff", "mov wzr, #0xf0f0f0f0"]
    ranges = ["mov sp, #0", "mov wsp, #-1", "mov x0, #0x12345678"]
    bad = invalid + ranges
    run = subprocess.run(["llvm-mc", "-triple=aarch64", "-mattr=+all", "-show-encoding"],
                         input="\n".join(bad) + "\n", capture_output=True, text=True)
    diagnostics = re.findall(r"<stdin>:(\d+):\d+: error:", run.stderr)
    assert run.returncode and "encoding:" not in run.stdout
    assert list(map(int, diagnostics)) == list(range(1, len(bad) + 1)), run.stderr
    for line in bad:
        expect_rejection(p, line, v.Status.OPERAND if line in invalid else v.Status.RANGE)

    # LLVM accepts these by dropping the high bits. A typed operand must fit.
    overflow = ["mov w0, #0x100000000", "mov w0, #0x1ffffffff",
                "mov w0, #-2147483649", "mov w0, #-4294967296"]
    assert mc(overflow) == mc(["mov w0, #0", "mov w0, #-1", "mov w0, #0x7fffffff", "mov w0, #0"])
    for line in overflow:
        expect_rejection(p, line, v.Status.RANGE)
    print(f"MOV {len(lines)} matching encodings, {len(bad)} matching rejections, "
          f"{len(overflow)} LLVM truncations rejected by the typed selector")


def check(db, details):
    records = list(inventory(next(t for t in db["instructions"] if t["name"] == "A64")))
    assert len(records) == 292
    rows = []
    for j, (node, alias) in enumerate(records, 1):
        system = mnemonic(node) in ("sys", "sysl", "sysp")
        assert system == (119 <= j <= 141), (j, node["name"])
        if not system:
            rows.append((j, node, alias))
    lines = list(samples())
    raws = mc(lines)
    assert len(set(raws)) == len(rows) == 269
    asm = mc([" ".join(f"0x{x:02x}" for x in raw) for raw in raws], True)
    p = profile()
    scalar = Counter()
    stores = 0
    preferred, explicit, counts, differences = [], [], Counter(), []
    for (j, node, alias), line, raw, llvm in zip(rows, lines, raws, asm, strict=True):
        assert len(raw) == 4 and line.split()[0] == mnemonic(alias), (j, line)
        if 64 <= j <= 106 or 234 <= j <= 283:
            scalar[scalar_sample(p, j, line, raw)] += 1
        elif 158 <= j <= 233:
            store_sample(p, line, raw)
            stores += 1
        elif 284 <= j <= 292:
            simd_sample(p, j, line, raw)
        fields = diagram(node, int.from_bytes(raw, "little"))
        assert value(alias["condition"], fields), (j, line, fields)
        selected = value(alias["preferred"], fields)
        if not selected:
            assert alias["preferred"] == {"_type": "AST.Bool", "value": False}
        counts["preferred" if selected else "assembly-only"] += 1
        i = decode(p, raw)
        assert i.available and i.advance == 4 and i.bytes == i.encode() == i.replay() == raw, (j, i)
        shown, full = reading(j, i, True), reading(j, i, False)
        assert shown == i.format()
        assert (shown.split()[0] == mnemonic(alias)) == selected, (j, shown, line)
        assert full.split()[0] == mnemonic(node), (j, full, node["name"])
        if normalize(shown) != normalize(llvm):
            # LLVM uses BFI with ZR, or the explicit spelling for LSUI,
            # SUBPS and the two widening shifts. Both spellings reassemble.
            differences.append(j)
            if j in (87, 102):
                zr = "wzr" if j == 87 else "xzr"
                expected = shown.replace("bfc", "bfi").replace(", #5", f", {zr}, #5")
            else:
                expected = full
            assert normalize(llvm) == normalize(expected), (j, llvm, shown, full)
        preferred.append(shown)
        explicit.append(full)
        if details:
            print(j, node["name"], alias["operation_id"], raw.hex(), line, shown, full,
                  " ".join(llvm.split()), sep="\t")
    assert scalar == Counter(unique=91, ambiguous=2)
    print(f"Scalar selection {scalar['unique']} matching encodings, "
          f"{scalar['ambiguous']} ambiguities checked through both exact forms")
    assert stores == 76
    print(f"LSUI and LSE store alias selection {stores} matching encodings")
    check_mov(p)
    simd_checks(p)
    assert counts == Counter(preferred=231, **{"assembly-only": 38})
    assert differences == [87, 102, *range(158, 170), 242, 291, 292], differences
    for forms in (preferred, explicit):
        for (j, _, _), line, raw, rebuilt in zip(rows, forms, raws, mc(forms), strict=True):
            assert rebuilt == raw, (j, line, raw.hex(), rebuilt.hex())
    print(f"A64 {len(records)} aliases, {len(rows)} outside SYS/SYSL/SYSP, "
          f"{counts['preferred']} preferred, {counts['assembly-only']} assembly-only")
    print(f"LLVM MC {len(rows) - len(differences)} normalized text matches, "
          f"{len(differences)} alternate spellings, {2 * len(rows)} matching reassemblies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instructions", type=Path)
    parser.add_argument("--details", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Run without -O to enable comparisons")
    source = args.instructions.read_bytes()
    if hashlib.sha256(source.replace(b"\r\n", b"\n")).hexdigest() != DIGEST:
        raise ValueError("use AARCHMRS 2026-03_rel build 751 Instructions.json")
    if "LLVM version 21.1.0" not in subprocess.check_output(["llvm-mc", "--version"], text=True):
        raise ValueError("use LLVM MC 21.1.0")
    check(json.loads(source), args.details)


if __name__ == "__main__":
    main()
