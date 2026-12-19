"""Compare Varcha's APX and AVX10.2 forms with Intel XED and LLVM 21.

A second reference for the encoder and the `op_info` metadata of the
forms that iced predates. See backends/x86/OPINFO.md#apx-and-avx102.

Inputs, all read at run time:

* the Varcha listing from the `opinfo_refs` example: one row per mode,
  form ID and operand shape with the canonical bytes and every `OpInfo`
  field;
* the test-only XED adapter `tools/xed_opinfo.c`, built against the
  pinned XED 65b44abb kit;
* `llvm-mc` 21 for disassembly and LLVM's own re-encoding;
* the JSON dump of LLVM 21.1.0's X86 TableGen records.

For every selected row the checker decodes the bytes with both
references, re-encodes them with both, and decodes single-field
variants (W, L, writemask, zeroing, EVEX.b) to learn what each reference
accepts. Every difference must fall in a reviewed class with its exact
count. Nothing here enters the product.

    cargo run --release -p varcha-x86 --all-features --example opinfo_refs > target/a5ref/varcha.tsv
    python3 -I -B tools/check_opinfo_refs.py --varcha target/a5ref/varcha.tsv \\
        --xed target/a5ref/xed_opinfo --llvm-mc llvm-mc-21 --tablegen target/a5ref/x86-21.json
"""

import argparse
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field

LEGACY_PREFIXES = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3}
TRIPLES = {16: "i386-unknown-unknown-code16", 32: "i686-unknown-unknown", 64: "x86_64-unknown-unknown"}
MATTR = ",".join("+" + f for f in (
    "egpr ndd nf ccmp cf zu ppx push2pop2 avx10.2-512 movrs amx-tile amx-int8 amx-bf16 "
    "amx-fp16 amx-complex amx-movrs amx-transpose amx-avx512 amx-fp8 amx-tf32 usermsr "
    "cmpccxadd raoint movdiri movdir64b enqcmd invpcid sha512 sm3 sm4 avxvnniint16 "
    "avxvnniint8 avxifma avxneconvert prefetchi uintr kl widekl").split())
# Separates the inputs in one llvm-mc run: MOV of a distinctive immediate.
SENTINEL = {16: "66b8efbeadde", 32: "b8efbeadde", 64: "48b8efbeaddeefbeadde"}


# ---------------------------------------------------------------- Varcha rows

@dataclass
class Row:
    mode: int
    code: int
    shape: str
    cls: str
    raw: bytes
    text: str
    mnemonic: str
    encoding: str
    map: str
    prefix: str
    opcode: int
    group: str
    rm_group: str
    modrm: str
    operand_size: str
    address_size: str
    w: str
    l: str
    operands: list
    memory_bits: int
    broadcast_bits: int
    modes: int
    flags: frozenset
    cpuid: str
    op_code_string: str
    instruction_string: str
    reads: int
    writes: int
    flags_read: int
    flags_changed: int
    xed: object = None
    llvm: object = None
    probes: dict = field(default_factory=dict)

    @property
    def key(self):
        return f"{self.mode}:{self.code:#x}:{self.shape}"


def load_varcha(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        header = f.readline().rstrip("\n").split("\t")
        for line in f:
            v = dict(zip(header, line.rstrip("\n").split("\t")))
            rows.append(Row(
                mode=int(v["mode"]), code=int(v["code"], 16), shape=v["shape"], cls=v["class"],
                raw=bytes.fromhex(v["bytes"]), text=v["text"], mnemonic=v["mnemonic"],
                encoding=v["encoding"], map=v["map"], prefix=v["prefix"],
                opcode=int(v["opcode"], 16), group=v["group"], rm_group=v["rm_group"],
                modrm=v["modrm"], operand_size=v["operand_size"], address_size=v["address_size"],
                w=v["w"], l=v["l"],
                operands=[] if v["operands"] == "-" else v["operands"].split(";"),
                memory_bits=int(v["memory_bits"]), broadcast_bits=int(v["broadcast_bits"]),
                modes=int(v["modes"]),
                flags=frozenset() if v["flags"] == "-" else frozenset(v["flags"].split(",")),
                cpuid=v["cpuid"], op_code_string=v["op_code_string"],
                instruction_string=v["instruction_string"], reads=int(v["reads"], 16),
                writes=int(v["writes"], 16), flags_read=int(v["flags_read"], 16),
                flags_changed=int(v["flags_changed"], 16)))
    return rows


# ------------------------------------------------------------ byte layouts

@dataclass
class Layout:
    kind: str        # evex, vex3, vex2, rex2, rex, legacy
    at: int          # offset of the EVEX, VEX, REX2 or REX prefix, or of the opcode
    opcode_at: int


def layout(raw, mode):
    i = 0
    while i < len(raw) and raw[i] in LEGACY_PREFIXES:
        i += 1
    b = raw[i]
    if b == 0x62 and (mode == 64 or raw[i + 1] >= 0xC0):
        return Layout("evex", i, i + 4)
    if b == 0xC4 and (mode == 64 or raw[i + 1] >= 0xC0):
        return Layout("vex3", i, i + 3)
    if b == 0xC5 and (mode == 64 or raw[i + 1] >= 0xC0):
        return Layout("vex2", i, i + 2)
    if b == 0xD5 and mode == 64:
        return Layout("rex2", i, i + 2)
    if mode == 64 and 0x40 <= b <= 0x4F:
        return Layout("rex", i, i + 1)
    return Layout("legacy", i, i)


def evex_fields(raw, lay):
    p0, p1, p2 = raw[lay.at + 1], raw[lay.at + 2], raw[lay.at + 3]
    return {"map": p0 & 7, "w": p1 >> 7, "pp": p1 & 3, "ll": (p2 >> 5) & 3,
            "b": (p2 >> 4) & 1, "z": p2 >> 7, "aaa": p2 & 7, "nf": (p2 >> 2) & 1}


def with_bits(raw, index, clear, set_):
    out = bytearray(raw)
    out[index] = (out[index] & ~clear & 0xFF) | set_
    return bytes(out)


def probes(row):
    """Single-field variants of the canonical bytes, keyed by purpose."""
    raw, lay, out = row.raw, layout(row.raw, row.mode), {}
    apx_evex = row.cls == "apx" and lay.kind == "evex"
    if lay.kind == "evex":
        p1, p2 = lay.at + 2, lay.at + 3
        out["w"] = with_bits(raw, p1, 0x80, (raw[p1] ^ 0x80) & 0x80)
        if apx_evex:
            return out
        e = evex_fields(raw, lay)
        for ll in range(4):
            if ll != e["ll"]:
                out[f"l{ll}"] = with_bits(raw, p2, 0x60, ll << 5)
        if e["aaa"] == 0:
            out["k"] = with_bits(raw, p2, 0x07, 1)
            out["kz"] = with_bits(raw, p2, 0x87, 0x81)
        else:
            out["kz"] = with_bits(raw, p2, 0x80, 0x80)
        if e["z"] == 0 and e["aaa"] == 0:
            out["z"] = with_bits(raw, p2, 0x80, 0x80)
        if e["b"] == 0:
            out["b"] = with_bits(raw, p2, 0x10, 0x10)
    elif lay.kind == "vex3":
        out["w"] = with_bits(raw, lay.at + 2, 0x80, (raw[lay.at + 2] ^ 0x80) & 0x80)
        out["l1" if not raw[lay.at + 2] & 4 else "l0"] = with_bits(
            raw, lay.at + 2, 0x04, (raw[lay.at + 2] ^ 0x04) & 0x04)
    elif lay.kind == "vex2":
        out["l1" if not raw[lay.at + 1] & 4 else "l0"] = with_bits(
            raw, lay.at + 1, 0x04, (raw[lay.at + 1] ^ 0x04) & 0x04)
    elif lay.kind == "rex2":
        out["w"] = with_bits(raw, lay.at + 1, 0x08, (raw[lay.at + 1] ^ 0x08) & 0x08)
    return out


# ------------------------------------------------------------------- XED

@dataclass
class XedOperand:
    name: str
    visibility: str
    action: str
    bits: int
    reg: str
    width: str
    xtype: str
    elements: int
    nonterminal: str


@dataclass
class Xed:
    ok: bool
    error: str = ""
    length: int = 0
    iclass: str = ""
    iform: str = ""
    isa_set: str = ""
    extension: str = ""
    category: str = ""
    memory_bytes: int = 0
    cpuid: tuple = ()
    attributes: frozenset = frozenset()
    fields: dict = field(default_factory=dict)
    operands: list = field(default_factory=list)
    rflags: tuple = (0, 0, 0)
    text: str = ""
    encoded: str = ""

    def f(self, name):
        return self.fields.get(name, 0)

    def explicit(self):
        return [o for o in self.operands if o.visibility == "EXPLICIT"]


def parse_xed(line):
    v = line.rstrip("\n").split("\t")
    if v[2] != "ok":
        return (int(v[0]), v[1]), Xed(ok=False, error=v[2])
    groups = []
    if v[10] != "-":
        for g in v[10].split("|"):
            tests = []
            for rec in g.split(","):
                name, spec = rec.split(":", 1)
                m = re.fullmatch(r"([0-9a-f]+)\.([0-9a-f]+)\.(\w+)\.(\d+)-(\d+)=([0-9a-f]+)", spec)
                leaf, sub, reg, lo, hi, val = m.groups()
                lo, hi = int(lo), int(hi)
                mask = ((1 << (hi - lo + 1)) - 1) << lo
                tests.append((name, int(leaf, 16), int(sub, 16), reg.lower(), mask,
                              int(val, 16) << lo))
            groups.append(tuple(tests))
    fields = {}
    if v[12] != "-":
        for kv in v[12].split(","):
            k, x = kv.split("=")
            fields[k] = int(x)
    ops = []
    if v[13] != "-":
        for o in v[13].split(";"):
            name, vis, act, bits, reg, width, xtype, elements, nt = o.split("/")
            ops.append(XedOperand(name, vis, act, int(bits), reg, width, xtype, int(elements), nt))
    rf = tuple(int(x, 16) for x in v[14].split(".")) if v[14] != "-" else (0, 0, 0)
    return (int(v[0]), v[1]), Xed(
        ok=True, length=int(v[3]), iclass=v[4], iform=v[5], isa_set=v[6], extension=v[7],
        category=v[8], memory_bytes=int(v[9]), cpuid=tuple(groups),
        attributes=frozenset() if v[11] == "-" else frozenset(v[11].split(",")),
        fields=fields, operands=ops, rflags=rf, text=v[15], encoded=v[16])


def run_xed(adapter, inputs):
    text = "".join(f"{m} {h}\n" for m, h in inputs)
    out = subprocess.run([adapter], input=text, capture_output=True, text=True, check=True).stdout
    result = dict(parse_xed(line) for line in out.splitlines())
    if len(result) != len(set(inputs)):
        raise SystemExit("XED adapter output does not match its input")
    return result


# ------------------------------------------------------------------ LLVM

@dataclass
class Llvm:
    ok: bool
    name: str = ""
    text: str = ""
    encoded: bytes = b""
    count: int = 0


def run_llvm(llvm_mc, mode, hexes):
    """Disassemble each input as its own block, separated by a sentinel."""
    block = lambda h: "[" + ",".join(f"0x{h[i:i + 2]}" for i in range(0, len(h), 2)) + "]"
    sentinel = bytes.fromhex(SENTINEL[mode])
    lines = []
    for h in hexes:
        lines.append(block(h))
        lines.append(block(SENTINEL[mode]))
    proc = subprocess.run(
        [llvm_mc, "--disassemble", f"-triple={TRIPLES[mode]}", f"-mattr={MATTR}",
         "--show-encoding", "--show-inst", "--output-asm-variant=1"],
        input="\n".join(lines) + "\n", capture_output=True, text=True)
    warned = set()
    for w in re.finditer(r"<stdin>:(\d+):\d+: warning", proc.stderr):
        warned.add((int(w.group(1)) - 1) // 2)
    insts, cur = [], None
    for line in proc.stdout.splitlines():
        m = re.match(r"\t(.*?)\s*# encoding: \[(.*)\]$", line)
        if m:
            cur = [m.group(1).replace("\t", " ").strip(),
                   bytes(int(x, 16) for x in m.group(2).split(",") if x), None]
            insts.append(cur)
            continue
        m = re.match(r"\s*# <MCInst #\d+ (\w+)", line)
        if m and cur is not None and cur[2] is None:
            cur[2] = m.group(1)
    result, k = {}, 0
    for n, h in enumerate(hexes):
        seg = []
        while insts[k][1] != sentinel:
            seg.append(insts[k])
            k += 1
        k += 1
        if len(seg) == 1 and n not in warned:
            result[h] = Llvm(True, seg[0][2], seg[0][0], seg[0][1], 1)
        else:
            result[h] = Llvm(False, seg[0][2] if seg else "", seg[0][0] if seg else "",
                             b"", len(seg))
    if k != len(insts):
        raise SystemExit("llvm-mc output does not match its input")
    return result


def defname(v):
    return v["def"] if isinstance(v, dict) else v


def bits_value(bits):
    return sum((1 << i) for i, b in enumerate(bits) if b)


