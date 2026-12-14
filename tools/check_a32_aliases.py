"""Independent A32/T32 InstructionAlias census. Static LLVM checks only.

Use the installed wheel and the same AARCHMRS release and LLVM 21.1.0 as
check_aarchmrs.py. The independent assembly examples below follow the alias
children in the pinned file, in order. A vertical bar gives a second spelling
for an alias that LLVM cannot assemble directly. Each must still satisfy the
encoding diagram and the alias condition. A leading * requests an IT EQ slot.
"""
import argparse
from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

from varcha import Decoder, TokenRole, profile_options

# The SDK check runs with Python -I. Load only this sibling by path so
# imports of varcha still resolve to the isolated wheel.
aarchmrs = runpy.run_path(str(Path(__file__).with_name("check_aarchmrs.py")))
DIGEST, FEATURES = aarchmrs["DIGEST"], aarchmrs["FEATURES"]
TOTALS, TRIPLES = aarchmrs["TOTALS"], aarchmrs["TRIPLES"]
inventory, profile = aarchmrs["inventory"], aarchmrs["profile"]

# A32 and T32 share the same 36 NEON assembly cases. Compare the less-than
# aliases against the reversed inputs and the immediate logic aliases against
# the *complement*, at the stated width. Shift by zero is a copy or a narrow.
NEON = """
vclt.s16 d1,d2,d3
vclt.s16 q1,q2,q3
vcle.u32 d1,d2,d3
vcle.u32 q1,q2,q3
vrshr.s16 d1,d2,#0|vorr d1,d2,d2
vshr.u16 d1,d2,#0|vorr d1,d2,d2
vmov d1,d2
vrshr.s16 q1,q2,#0|vorr q1,q2,q2
vshr.u16 q1,q2,#0|vorr q1,q2,q2
vmov q1,q2
vcle.f32 d1,d2,d3
vcle.f32 q1,q2,q3
vacle.f32 d1,d2,d3
vacle.f32 q1,q2,q3
vclt.f32 d1,d2,d3
vclt.f32 q1,q2,q3
vaclt.f32 d1,d2,d3
vaclt.f32 q1,q2,q3
vext.16 d1,d2,d3,#2
vext.32 q1,q2,q3,#2
vzip.32 d1,d2
vuzp.32 d1,d2
vrshrn.i16 d1,q2,#0|vmovn.i16 d1,q2
vshrn.i16 d1,q2,#0|vmovn.i16 d1,q2
vqrshrn.s16 d1,q2,#0|vqmovn.s16 d1,q2
vqshrn.u16 d1,q2,#0|vqmovn.u16 d1,q2
vqshrun.s16 d1,q2,#0|vqmovun.s16 d1,q2
vqrshrun.s16 d1,q2,#0|vqmovun.s16 d1,q2
vorn.i32 d1,#0xffffffed|vorr.i32 d1,#0x12
vorn.i32 q1,#0xffffffed|vorr.i32 q1,#0x12
vand.i32 d1,#0xffffffed
vand.i32 q1,#0xffffffed
vorn.i16 d1,#0xffed|vorr.i16 d1,#0x12
vorn.i16 q1,#0xffed|vorr.i16 q1,#0x12
vand.i16 d1,#0xffed
vand.i16 q1,#0xffed
"""
FLOAT = """
vpush {s2-s5}
vstmia r4!, {s2-s5}
vpush {d2-d5}
vstmia r4!, {d2-d5}
vldmia r4!, {s2-s5}
vpop {s2-s5}
vldmia r4!, {d2-d5}
vpop {d2-d5}
vldr.16 s2,[pc,#12]
vldr s2,[pc,#12]
vldr d2,[pc,#12]
ldc p14,c5,[pc,#12]
"""
A32 = """
ldrd r2,r3,[pc,#12]
ldrh r2,[pc,#12]
ldrsb r2,[pc,#12]
ldrsh r2,[pc,#12]
rrx r1,r2
lsr r1,r2,#32
lsl r1,r2,#5
asr r1,r2,#32
ror r1,r2,#5
rrxs r1,r2
asrs r1,r2,#5
rors r1,r2,#5
lsls r1,r2,#5
lsrs r1,r2,#5
asrs r1,r2,r3
rors r1,r2,r3
lsrs r1,r2,r3
lsls r1,r2,r3
ror r1,r2,r3
asr r1,r2,r3
lsl r1,r2,r3
lsr r1,r2,r3
sub r1,pc,#0
add r1,pc,#12
movw r1,#12
ldr r2,[pc,#12]
ldrb r2,[pc,#12]
push {r3}
pop {r3}
rfefa r5!
rfeea r5!
rfefd r5!
rfeed r5!
stmed r5!,{r1,r2}|stmda r5!,{r1,r2}
ldmfa r5!,{r1,r2}|ldmda r5!,{r1,r2}
stmea r5!,{r1,r2}
ldmfd r5!,{r1,r2}
pop {r1,r2}
push {r1,r2}
stmfd r5!,{r1,r2}
ldmea r5!,{r1,r2}
stmfa r5!,{r1,r2}|stmib r5!,{r1,r2}
ldmed r5!,{r1,r2}|ldmib r5!,{r1,r2}
""" + FLOAT + """
ldc p14,c5,[pc],{12}
""" + NEON + """
pli .Ldest
pli [pc,#12]
pld [pc,#12]
"""
T32 = """
adds r1,r2,r3
subs r1,r2,r3
adds r1,r2,#3
subs r1,r2,#3
asrs r1,r2,#3
*lsreq r1,r2,#3
*lsleq r1,r2,#3
movs r1,r2
lsls r1,r2,#3
lsrs r1,r2,#3
*asreq r1,r2,#3
movs r1,#3
*addeq r1,r1,#12
adds r1,#3
adds r1,r1,#12
*subeq r1,r1,#12
subs r1,#3
subs r1,r1,#12
ands r1,r2
eors r1,r2
asrs r1,r2
*asreq r1,r2
movs r1,r1,asr r2
*lsleq r1,r2
movs r1,r1,lsl r2
lsls r1,r2
*lsreq r1,r2
lsrs r1,r2
movs r1,r1,lsr r2
*roreq r1,r2
rors r1,r2
movs r1,r1,ror r2
adcs r1,r2
sbcs r1,r2
rsbs r1,r2,#0
orrs r1,r2
muls r1,r2,r1
bics r1,r2
mvns r1,r2
*addeq r8,r2
add r1,pc,#12|adr.n r1,#12
stmdb sp!,{r1,r2}|push {r1,r2}
ldm sp!,{r1,r2}|pop {r1,r2}
stmea r5!,{r1,r2}
ldmfd r5!,{r1,r2}
""" + NEON + FLOAT + """
rfefa r5!|rfedb r5!
stmea.w r5!,{r1,r2}
stm r5!,{r1,r8}
stmea r5!,{r1,r8}
ldmfd.w r5!,{r1,r2}
ldm r5!,{r1,r8}
ldmfd r5!,{r1,r8}
pop {r1,r8}
pop.w {r1,r2}
push {r1,r8}
push.w {r1,r2}
stmfd r5!,{r1,r2}
ldmea r5!,{r1,r2}
rfefd r5!
ldrd r2,r3,[pc,#12]
*andeq.w r1,r1,r2
ands.w r1,r1,r2
tst.w r1,r2
*biceq.w r1,r1,r2
bics.w r1,r1,r2
*orreq.w r1,r1,r2
orrs.w r1,r1,r2
rrx r1,r2
lsr r8,r2,#3
*lsreq.w r1,r2,#3
lsl r8,r2,#3
*lsleq.w r1,r2,#3
mov.w r1,r2
*moveq.w r1,r2
asr r8,r2,#3
*asreq.w r1,r2,#3
ror r1,r2,#3
rrxs r1,r2
asrs r8,r2,#3
asrs.w r1,r2,#3
rors r1,r2,#3
movs.w r1,r2
lsls r8,r2,#3
lsls.w r1,r2,#3
lsrs r8,r2,#3
lsrs.w r1,r2,#3
*mvneq.w r1,r2
mvns.w r1,r2
*eoreq.w r1,r1,r2
eors.w r1,r1,r2
*addeq.w r1,r2,r3
add.w r1,r1,r2
adds.w r1,r2,r3
add.w r1,sp,r1
cmn.w r1,r2
*adceq.w r1,r1,r2
adcs.w r1,r1,r2
*sbceq.w r1,r1,r2
sbcs.w r1,r1,r2
*subeq.w r1,r2,r3
subs.w r1,r2,r3
sub.w r1,sp,r2
cmp.w r1,r2
udf.w #12
bne.w #28
b.w #12
*moveq.w r1,#12
movs.w r1,#12
*addeq.w r1,r2,#3
adds.w r1,r2,#3
add.w r1,sp,#12
*subeq.w r1,r2,#3
subs.w r1,r2,#3
sub.w sp,sp,#12
cmp.w r1,#12
*rsbeq.w r1,r2,#0
rsbs.w r1,r2,#0
addw r1,r2,#3
addw r1,sp,#12
adr.w r1,.Ldest
add r8,pc,#12
addw r1,pc,#12
subw r1,r2,#3
subw sp,sp,#12
sub r1,pc,#0|subw r1,pc,#0
movw r1,#12
strb.w r1,[r2,r3]
ldrb.w r1,[r2,r3]
strh.w r1,[r2,r3]
ldrh.w r1,[r2,r3]
str.w r1,[r2,r3]
ldr.w r1,[r2,r3]
pop {r8}
push {r8}
strb.w r1,[r2,#12]
ldrb.w r1,[r2,#12]
strh.w r1,[r2,#12]
ldrh.w r1,[r2,#12]
str.w r1,[r2,#12]
ldr.w r1,[r2,#12]
pld [pc,#12]
ldrb r1,[pc,#12]
ldrh r1,[pc,#12]
ldr.w r1,.Ldest
ldr r8,[pc,#12]
ldrsb.w r1,[r2,r3]
ldrsh.w r1,[r2,r3]
ldrsb r1,[pc,#12]
pli [pc,#12]
ldrsh r1,[pc,#12]
asrs r8,r2,r3
asrs.w r1,r1,r2
rors r8,r2,r3
rors.w r1,r1,r2
lsrs r8,r2,r3
lsrs.w r1,r1,r2
movs.w r1,r1,lsl r2
lsls r8,r2,r3
lsls.w r1,r1,r2
ror r8,r2,r3
*roreq.w r1,r1,r2
asr r8,r2,r3
*asreq.w r1,r1,r2
lsl r8,r2,r3
*lsleq.w r1,r1,r2
lsr r8,r2,r3
*lsreq.w r1,r1,r2
*moveq.w r1,r1,lsl r2
sxth.w r1,r2
uxth.w r1,r2
sxtb.w r1,r2
uxtb.w r1,r2
rev.w r1,r2
rev16.w r1,r2
revsh.w r1,r2
*muleq.w r1,r2,r1|mul r1,r2,r1
"""


def check_fields(mode, leaf, raw):
    encoding = leaf["encoding"]
    if mode == "T32" and len(raw) == 4:
        raw = raw[2:] + raw[:2]
    assert len(raw) * 8 == encoding["width"], (leaf["name"], raw.hex())
    number = int.from_bytes(raw, "little")
    fields = {}
    for field in encoding["values"]:
        start, size = field["range"]["start"], field["range"]["width"]
        value = format(number >> start & ((1 << size) - 1), f"0{size}b")
        pattern = field["value"]["value"].strip("'").replace("x", ".")
        assert re.fullmatch(pattern, value), (leaf["name"], field.get("name"), pattern, value)
        if "name" in field:
            fields[field["name"]] = value
    return fields


def condition(tree, fields, it):
    """Only the subset of the Arm expression language used by these witnesses.
    Bitstrings keep their width until explicitly converted. All modified
    immediate examples use unrotated values that fit into one byte.
    """
    def read(node):
        kind = node["_type"]
        if kind == "AST.Identifier":
            return fields[node["value"]]
        if kind in {"AST.Integer", "AST.Bool"}:
            return node["value"]
        if kind == "Values.Value":
            return node["value"].strip("'")
        if kind == "AST.Function":
            name, args = node["name"], node["arguments"]
            if name == "InITBlock":
                return it
            if name == "IsFeatureImplemented":
                assert args[0]["value"] == "FEAT_FP16"
                return True
            arg = read(args[0])
            value = int(arg, 2)
            if name == "UInt":
                return value
            if name == "SInt":
                return value - (1 << len(arg)) if arg[0] == "1" else value
            if name == "BitCount":
                return arg.count("1")
            if name in {"T32EncodingExists", "A32EncodingExists", "T32ExpandImm"}:
                assert value <= 255
                return value if name == "T32ExpandImm" else True
        if kind == "AST.SquareOp":
            arg, = node["arguments"]
            value = read(node["var"])
            if arg["_type"] == "AST.Slice":
                hi, lo = read(arg["left"]), read(arg["right"])
                return value[len(value) - hi - 1:len(value) - lo]
            return value[-read(arg) - 1]
        if kind == "AST.UnaryOp":
            value = read(node["expr"])
            if node["op"] == "!":
                return not value
            assert node["op"] == "NOT" and len(value) == 1
            return str(1 - int(value))
        if kind == "AST.BinaryOp":
            op, left = node["op"], read(node["left"])
            if op == "IN":
                return any(re.fullmatch(read(v).replace("x", "."), left)
                           for v in node["right"]["values"])
            right = read(node["right"])
            if op == "::":
                return left + right
            if op in {"==", "!="}:
                if isinstance(left, str) and isinstance(right, str):
                    left, right = int(left, 2), int(right, 2)
                return (left == right) == (op == "==")
            if op == "XOR":
                return str(int(left) ^ int(right))
            if op == "&&":
                return left and right
            if op == "||":
                return left or right
            if op == "MOD":
                return left % right
            if op == ">":
                return left > right
            if op == "<":
                return left < right
            if op == ">=":
                return left >= right
        raise AssertionError(node)
    return read(tree)


IT = bytes.fromhex("08bf")


@lru_cache(maxsize=None)
def llvm(mode, text, it, decode=False):
    args = ["llvm-mc", "--triple=" + TRIPLES[mode], "-mattr=" + FEATURES, "--show-encoding"]
    if decode:
        args.append("--disassemble")
        text = " ".join(f"0x{x:02x}" for x in (IT if it else b"") + text)
    else:
        text = ("it eq\n" if it else "") + text
    run = subprocess.run(args, input=text + "\n", capture_output=True, text=True)
    if run.returncode or run.stderr:
        if not decode and run.returncode == 1 and ": error:" in run.stderr:
            return None, run.stderr.splitlines()[0]
        raise ValueError(f"{text}: {run.stderr}")
    records = []
    for line in run.stdout.splitlines():
        if "encoding: [" in line:
            source, enc = line.split("@ encoding: [")
            records.append((bytes(int(x, 16) for x in enc.split("]")[0].split(",")),
                            " ".join(source.split())))
    if it:
        assert records.pop(0) == (IT, "it eq")
    result, = records
    return result


@lru_cache(maxsize=None)
def symbolic(mode, text, target, size):
    """Resolve a real local label instead of treating an absolute address
    as the displacement that LLVM expects in a numeric instruction operand.
    The isolated instruction starts at 0 and the label is forward.
    """
    assert ".Ldest" in text and size < target <= 32
    source = f"{text}\n.space {target - size}\n.Ldest:\n"
    command = ["llvm-mc", "--triple=" + TRIPLES[mode], "-mattr=" + FEATURES, "-filetype=obj", "-o", "-"]
    run = subprocess.run(command, input=source.encode(), capture_output=True)
    if run.returncode or run.stderr:
        raise ValueError(f"{text}: {run.stderr}")
    # ELF32 little-endian ET_REL. No unresolved relocations, a single
    # executable PROGBITS section and exactly the requested padding.
    obj = run.stdout
    assert obj[:6] == b"\x7fELF\x01\x01" and obj[16:20] == b"\x01\x00\x28\x00"
    start, = struct.unpack_from("<I", obj, 32)
    stride, count = struct.unpack_from("<HH", obj, 46)
    contents = []
    for index in range(count):
        _, kind, flags, _, offset, length = struct.unpack_from("<6I", obj, start + index * stride)
        assert kind not in {4, 9}
        if kind == 1 and flags & 4:
            contents.append(obj[offset:offset + length])
    data, = contents
    assert data[size:] == bytes(target - size)
    return data[:size]


# Four alias spellings assemble, but do not select the required encoding.
# Demand the precise discrepancy in addition to checking the fallback.
OTHER = {
    "T40": "0ff20c01",  # ADD PC chooses wide ADR
    "T41": "2de90600",  # STMDB SP! chooses wide PUSH
    "T42": "bde80600",  # LDM SP! chooses wide POP
    "T172": "aff10001",  # SUB PC chooses modified immediate, not ADR
}


def witness(mode, key, line):
    it = line.startswith("*")
    request, bar, alternative = line.lstrip("*").partition("|")
    if ".Ldest" in request:
        assert not bar and not it
        raw = symbolic(mode, request, 20 if mode == "A32" else 16, 4)
    else:
        raw, _ = llvm(mode, request, it)
    category = "direct"
    if bar:
        if key in OTHER:
            assert raw == bytes.fromhex(OTHER[key])
            category = "different-word"
        else:
            assert raw is None, (request, raw)
            category = "rejected"
        # Under IT, LLVM rejects MUL.W and silently narrows MUL. Assemble
        # the same fields outside IT where the non-S instruction must be
        # wide, then disassemble the chosen bytes with the actual IT state.
        raw, _ = llvm(mode, alternative, it and key != "T223")
    assert raw is not None, (key, request)
    actual, canonical = llvm(mode, raw, it, decode=True)
    assert actual == raw
    if key == "T223":
        assert canonical == "muleq r1, r2, r1"
        assert llvm(mode, canonical, it)[0] == bytes.fromhex("5143")
    return raw, it, category, request, canonical


def check_tokens(i, rendered):
    pos = 0
    significant = (TokenRole.REGISTER, TokenRole.IMMEDIATE, TokenRole.ADDRESS,
                   TokenRole.DISPLACEMENT, TokenRole.SYMBOL)
    for token in rendered.tokens:
        assert token.offset == pos and rendered.text.startswith(token.text, pos)
        pos += len(token.text)
        if token.role == TokenRole.MNEMONIC:
            assert token.offset == 0 and token.operand is None
        if token.operand is not None:
            assert 0 <= token.operand < len(i.operands)
        elif token.role in significant:
            # A multiple-register stack list carries no separate SP slot.
            assert token.text == "sp" and i.mnemonic.split(".")[0] in {"push", "pop"}
    assert pos == len(rendered.text) and rendered.tokens[0].role == TokenRole.MNEMONIC


def reassemble(mode, key, i, it, aliases):
    shown = i.render(aliases=aliases)
    check_tokens(i, shown)
    addresses = [token for token in shown.tokens if token.role == TokenRole.ADDRESS]
    if addresses:
        token, = addresses
        target = int(token.text, 0)
        named = i.render(aliases=aliases, symbols={target: ".Ldest"})
        check_tokens(i, named)
        assert named.text == shown.text.replace(token.text, ".Ldest")
        sym, = (s for s in named.tokens if s.role == TokenRole.SYMBOL)
        assert sym.operand == token.operand and not it
        encoded = symbolic(mode, named.text, target, len(i.bytes))
    else:
        encoded, _ = llvm(mode, shown.text, it)
        if key == "T223":
            assert shown.text == "muleq.w r1, r2, r1" and encoded is None
            return shown.text, "unsupported-width"
    assert encoded == i.bytes, (key, shown.text, i.bytes, encoded)
    return shown.text, "symbol" if addresses else "exact"


def spelling(text):
    return text.split()[0].split(".")[0]


def policy(key, preferred, request, normal, explicit):
    if not preferred:
        return "alternate"
    if spelling(request) == spelling(normal):
        return "preferred"
    if key in {"T22", "T24", "T28", "T31", "T204", "T215"}:
        assert spelling(request) == spelling(explicit)
        assert spelling(normal).startswith(("lsl", "asr", "lsr", "ror"))
        return "shift-priority"
    if key in {"T94", "T97"}:
        assert (spelling(request), spelling(normal)) in {("stmea", "stm"), ("ldmfd", "ldm")}
        return "address-synonym"
    assert key == "T172" and normal == "subw r1, pc, #0"
    return "plain-immediate"


def compare(tree, details):
    mode = tree["name"]
    cases = [line for line in (A32 if mode == "A32" else T32).splitlines() if line]
    leaves = list(inventory(tree))
    records = [(leaf, alias) for _, leaf in leaves for alias in leaf["children"]]
    assert (len(leaves), len(records)) == TOTALS[mode]
    assert len({(n["name"], a["name"]) for n, a in records}) == len(records)
    p = profile(mode)
    big = profile_options(p.target)["big-endian"]
    be = type(p)(p.target, p.mode, p.options | big)
    counts, words = Counter(), set()
    for j, ((leaf, alias), line) in enumerate(zip(records, cases, strict=True)):
        key = mode[0] + str(j)
        assert alias["_type"] == "Instruction.InstructionAlias"
        raw, it, category, request, canonical = witness(mode, key, line)
        head = alias["assembly"]["symbols"][0]["value"].lower()
        assert spelling(request) == head + ("eq" if it else "ne" if key == "T152" else "")
        fields = check_fields(mode, leaf, raw)
        assert condition(alias["condition"], fields, it), (key, fields)
        preferred = condition(alias["preferred"], fields, it)
        assert preferred or alias["preferred"] == {"_type": "AST.Bool", "value": False}
        words.add(raw)
        pair = None
        for proc, code, prefix in ((p, raw, IT), (be, raw[::-1] if mode == "A32" else
                b"".join(raw[n:n+2][::-1] for n in range(0, len(raw), 2)), IT[::-1])):
            group = list(Decoder(proc, (prefix if it else b"") + code))
            assert len(group) == 1 + it
            i = group[-1]
            assert i.available and i.bytes == code and i.replay() == code and i.encode() == code
            if proc == p:
                normal, status = reassemble(mode, key, i, it, True)
                explicit, other = reassemble(mode, key, i, it, False)
                pair = normal, explicit
                counts["alias-" + status] += 1
                counts["base-" + other] += 1
            else:
                assert pair == (i.format(), i.render(aliases=False).text)
        relation = policy(key, preferred, request, *pair)
        counts[relation] += 1
        counts[category] += 1
        counts["it"] += int(it)
        counts["two-spellings"] += int(pair[0] != pair[1])
        if details:
            print(key, leaf["name"], alias["name"], raw.hex(), relation, category,
                  request, canonical, *pair, sep="\t")
    print(mode, len(records), "aliases,", len(words), "distinct words,", dict(sorted(counts.items())))
    if mode == "A32":
        assert len(words) == 87 and counts == Counter({
            "alias-exact": 88, "alias-symbol": 7, "base-exact": 95,
            "direct": 77, "rejected": 18, "two-spellings": 39,
            "preferred": 31, "alternate": 64,
        })
    else:
        assert len(words) == 198 and counts == Counter({
            "alias-exact": 210, "alias-symbol": 13, "alias-unsupported-width": 1,
            "base-exact": 220, "base-symbol": 3, "base-unsupported-width": 1,
            "direct": 204, "rejected": 16, "different-word": 4,
            "two-spellings": 78, "it": 33, "preferred": 149, "alternate": 66,
            "shift-priority": 6, "address-synonym": 2, "plain-immediate": 1,
        })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instructions", type=Path)
    parser.add_argument("--details", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Run without -O to enable comparisons")
    data = args.instructions.read_bytes()
    if hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest() != DIGEST:
        raise ValueError("use AARCHMRS 2026-03_rel build 751 Instructions.json")
    if "LLVM version 21.1.0" not in subprocess.check_output(["llvm-mc", "--version"], text=True):
        raise ValueError("the alias comparison requires LLVM MC 21.1.0")
    trees = {t["name"]: t for t in json.loads(data)["instructions"]}
    for mode in ("A32", "T32"):
        compare(trees[mode], args.details)


if __name__ == "__main__":
    main()
