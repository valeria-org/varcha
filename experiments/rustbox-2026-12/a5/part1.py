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
            if has_modrm(row):
                out["reg"] = with_bits(raw, lay.opcode_at + 1, 0x08,
                                       (raw[lay.opcode_at + 1] ^ 0x08) & 0x08)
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
    if row.shape == "mem" and lay.kind in ("rex2", "rex", "legacy"):
        out["lock"] = b"\xf0" + raw
    if lay.kind in ("evex", "vex3", "vex2", "rex2") and has_modrm(row):
        out["reg"] = with_bits(raw, lay.opcode_at + 1, 0x08, (raw[lay.opcode_at + 1] ^ 0x08) & 0x08)
    return out


def has_modrm(row):
    return row.group != "-" or any(
        k.startswith(("RegisterOrMemory", "Memory", "VectorMemory", "IndexedMemory")) or
        k.endswith((", Reg)", ", Rm)")) for k in row.operands)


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


# ---------------------------------------------------------- normalization

VARCHA_MAP = {"Primary": 0, "Map0F": 1, "Map0F38": 2, "Map0F3A": 3, "Map4": 4, "Map5": 5,
              "Map6": 6, "Map7": 7}
LLVM_MAP = {"OB": 0, "TB": 1, "T8": 2, "TA": 3, "T_MAP4": 4, "T_MAP5": 5, "T_MAP6": 6,
            "T_MAP7": 7}
VARCHA_PP = {"Np": 0, "P66": 1, "PF3": 2, "PF2": 3}
LLVM_PP = {"PS": 0, "NoPrfx": 0, "PD": 1, "XS": 2, "XD": 3}
XED_ENCODING = {0: "Legacy", 1: "Vex", 2: "Evex", 3: "Xop"}
XED_PP = {0: 0, 1: 1, 2: 3, 3: 2}   # XED's VEX_PREFIX numbers F2 before F3
LLVM_ENCODING = {"EncNormal": "Legacy", "EncVEX": "Vex", "EncEVEX": "Evex", "EncXOP": "Xop"}
APX_F = (7, 1, "edx", 1 << 21, 1 << 21)
NCI = (0x29, 0, "ebx", 1, 1)
# Intel APX rev. 7, chapters 6-9, as in tools/check_apx_census.py: the
# instructions whose tables list APX_NCI_NDD_NF, always or with ND or NF.
ALWAYS_N3 = frozenset(
    "ADC ADD AND OR SBB SUB XOR DEC DIV IDIV IMUL INC MUL NEG NOT "
    "RCL RCR ROL ROR SAR SHL SHLD SHR SHRD LZCNT POPCNT TZCNT".split())
CONDITIONAL_N3 = frozenset("ADCX ADOX ANDN BEXTR BLSI BLSMSK BLSR BZHI".split())
LLVM_APX = {"HasNDD", "HasNF", "HasCF", "HasCCMP", "HasPPX", "HasZU", "HasEGPR", "HasPush2Pop2"}
LLVM_AVX10_2 = {"HasAVX10_2", "HasAVX10_2_512"}


def gpr_class(name):
    n = name.upper()
    if re.fullmatch(r"[ABCD]L|[ABCD]H|SPL|BPL|SIL|DIL|R\d+B", n):
        return "Gpr8"
    if re.fullmatch(r"[ABCD]X|SP|BP|SI|DI|R\d+W", n):
        return "Gpr16"
    if re.fullmatch(r"E[ABCD]X|ESP|EBP|ESI|EDI|R\d+D", n):
        return "Gpr32"
    if re.fullmatch(r"R[ABCD]X|RSP|RBP|RSI|RDI|R\d+", n):
        return "Gpr64"
    return None


def xed_class(name):
    n = name.upper()
    if gpr_class(n):
        return gpr_class(n)
    for prefix, cls in (("XMM", "Xmm"), ("YMM", "Ymm"), ("ZMM", "Zmm"), ("TMM", "Tile"),
                        ("MMX", "Mmx"), ("ST", "St"), ("CR", "Control"), ("DR", "Debug"),
                        ("BND", "Bound")):
        if n.startswith(prefix):
            return cls
    if re.fullmatch(r"K\d", n):
        return "Opmask"
    if n in ("ES", "CS", "SS", "DS", "FS", "GS"):
        return "Segment"
    return n


def varcha_fixed_class(rid):
    if 1 <= rid <= 32 or 129 <= rid <= 132:
        return "Gpr8"
    if 33 <= rid <= 64:
        return "Gpr16"
    if 65 <= rid <= 96:
        return "Gpr32"
    if 97 <= rid <= 128:
        return "Gpr64"
    if 237 <= rid <= 244:
        return "St"
    return f"id{rid}"


def varcha_kind(s):
    if m := re.fullmatch(r"Register\((\w+), (\w+)\)", s):
        return ("r", m.group(1), m.group(2))
    if m := re.fullmatch(r"RegisterOrMemory\((\w+)\)", s):
        return ("rm", m.group(1))
    if m := re.fullmatch(r"Fixed\(Register\((\d+)\)\)", s):
        return ("fixed", varcha_fixed_class(int(m.group(1))))
    if m := re.fullmatch(r"(Immediate|SignExtended|Relative|FarPointer|VectorMemory)\((\w+)\)", s):
        tag = {"Immediate": "imm", "SignExtended": "imm", "Relative": "rel", "FarPointer": "far",
               "VectorMemory": "m"}[m.group(1)]
        return (tag, int(m.group(2))) if tag in ("imm", "rel") else (tag,)
    return {"Memory": ("m",), "IndexedMemory": ("m",), "Offset": ("m",),
            "ImplicitMemory": ("m",), "One": ("one",), "Absolute": ("abs",)}[s]


def xed_field(nt):
    if nt in ("SEG", "SEG_MOV", "CR_R", "DR_R", "A_GPR_R") or re.search(r"_R\d?(_|$)", nt):
        return "Reg"
    if nt in ("X87", "A_GPR_B") or re.search(r"_B\d?(_|$)", nt):
        return "Rm"
    if re.search(r"_N\d?(_|$)", nt):
        return "Vvvv"
    if re.search(r"_SB$", nt):
        return "Opcode"
    return nt


def xed_kinds(x):
    """The operands XED shows in its listing, without the EVEX writemask."""
    out = []
    for o in x.operands:
        if o.visibility == "SUPPRESSED" or o.nonterminal == "MASK1":
            continue
        if o.name.startswith("REG"):
            if o.visibility == "IMPLICIT":
                out.append(("fixed", xed_class(o.reg)))
            else:
                out.append(("r", xed_class(o.reg), xed_field(o.nonterminal)))
        elif o.name in ("MEM0", "MEM1", "AGEN"):
            out.append(("m",))
        elif o.name == "IMM0" and o.visibility == "IMPLICIT":
            out.append(("one",))
        elif o.name in ("IMM0", "IMM1"):
            out.append(("imm", o.bits))
        elif o.name == "RELBR":
            out.append(("rel", o.bits))
        elif o.name == "ABSBR":
            out.append(("abs",))
        elif o.name == "PTR":
            out.append(("far",))
        else:
            out.append((o.name,))
    return out


def kinds_match(ours, theirs, shape):
    """Whether one Varcha operand kind describes what a reference shows."""
    if ours[0] == "rm":
        return theirs == ("m",) if shape == "mem" else theirs[:2] == ("r", ours[1]) and (
            len(theirs) < 3 or theirs[2] == "Rm")
    if ours[0] == "r" and len(theirs) == 2:     # LLVM has no field
        return theirs == ours[:2]
    return ours == theirs


def intel_variant(s):
    """Select the Intel alternative of each top-level {att|intel} block."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "$" and s[i + 1:i + 2] == "{":
            j = s.index("}", i)
            out.append(s[i:j + 1])
            i = j + 1
        elif c == "\\":
            out.append(s[i + 1])
            i += 2
        elif c == "{":
            depth, parts, j = 0, [[]], i + 1
            while True:
                ch = s[j]
                if ch == "$" and s[j + 1:j + 2] == "{":
                    k = s.index("}", j)
                    parts[-1].append(s[j:k + 1])
                    j = k + 1
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch == "|" and depth == 0:
                    parts.append([])
                    j += 1
                    continue
                parts[-1].append(ch)
                j += 1
            out.append("".join(parts[1]) if len(parts) > 1 else "")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


LLVM_REG = {"GR8": "Gpr8", "GR16": "Gpr16", "GR32": "Gpr32", "GR64": "Gpr64", "VR128": "Xmm",
            "VR128X": "Xmm", "FR16X": "Xmm", "FR32": "Xmm", "FR32X": "Xmm", "FR64": "Xmm",
            "FR64X": "Xmm", "VR256": "Ymm", "VR256X": "Ymm", "VR512": "Zmm", "VR64": "Mmx",
            "TILE": "Tile", "SEGMENT_REG": "Segment", "CONTROL_REG": "Control",
            "DEBUG_REG": "Debug", "RST": "St", "RSTi": "St", "BNDR": "Bound"}
LLVM_MEM_BITS = {"i8mem": 8, "i16mem": 16, "i32mem": 32, "i64mem": 64, "i128mem": 128,
                 "i256mem": 256, "i512mem": 512, "f16mem": 16, "f32mem": 32, "f64mem": 64,
                 "f80mem": 80, "f128mem": 128, "f256mem": 256, "f512mem": 512, "ssmem": 32,
                 "sdmem": 64, "shmem": 16}
LLVM_IMM_BITS = {"u8imm": 8, "i8imm": 8, "i16imm": 16, "i32imm": 32, "i64i32imm": 32,
                 "i64imm": 64, "i16i8imm": 8, "i32i8imm": 8, "i64i8imm": 8, "i16u8imm": 8,
                 "i32u8imm": 8, "i64u8imm": 8, "u4imm": 8}


def llvm_type(t):
    base = re.sub(r"(_NOREX2|_NOSP|_NOREX|_ABCD|_NOREX2_NOSP|_NOAX|_TC|WM)$", "", t)
    base = re.sub(r"_NOREX2", "", base)
    if base in LLVM_REG:
        return ("r", LLVM_REG[base])
    if re.fullmatch(r"VK\d+(WM)?(PAIR)?", t):
        return ("r", "Opmask")
    if t.endswith("mem") or "mem_" in t or t in ("anymem", "opaquemem", "sibmem"):
        return ("m",)
    if t in LLVM_IMM_BITS:
        return ("imm", LLVM_IMM_BITS[t])
    if "brtarget" in t:
        return ("rel",)
    return None


def llvm_operands(rec):
    """Ordered operands of the Intel AsmString, without the writemask and
    the rounding, condition and default-flags operands."""
    types = {}
    for dag in (rec["OutOperandList"], rec["InOperandList"]):
        for arg, name in dag["args"]:
            types[name] = defname(arg)
    out = []
    for name in re.findall(r"\$\{?(\w+)", intel_variant(rec["AsmString"])):
        t = types.get(name)
        if t is None or name == "mask" or t in ("AVX512RC", "ccode", "cflags"):
            continue
        k = llvm_type(t)
        out.append(k if k else ("?" + t,))
    return out


def llvm_tied(rec):
    return {a for a, _ in re.findall(r"\$(\w+)\s*=\s*\$(\w+)", rec["Constraints"])} | {
        b for _, b in re.findall(r"\$(\w+)\s*=\s*\$(\w+)", rec["Constraints"])}


def llvm_access(rec):
    """Read and write per Intel-order operand, from the record's outs, ins
    and tied-operand constraints."""
    outs = {name for _, name in rec["OutOperandList"]["args"]}
    ins = {name for _, name in rec["InOperandList"]["args"]}
    read, written = set(ins), set(outs)
    for a, b in re.findall(r"\$(\w+)\s*=\s*\$(\w+)", rec["Constraints"]):
        if a in outs or b in outs:
            read |= {a, b}
            written |= {a, b}
    types = {}
    for dag in (rec["OutOperandList"], rec["InOperandList"]):
        for arg, name in dag["args"]:
            types[name] = defname(arg)
    out = []
    for name in re.findall(r"\$\{?(\w+)", intel_variant(rec["AsmString"])):
        t = types.get(name)
        if t is None or name == "mask" or t in ("AVX512RC", "ccode", "cflags"):
            continue
        out.append((name in read, name in written, llvm_type(t)))
    return out


def varcha_cpuid(text):
    if text == "-":
        return frozenset()
    groups = []
    for alt in text.split("|"):
        tests = []
        for t in alt.split(","):
            leaf, sub, reg, mask, value, *_ = t.split(".")
            tests.append((int(leaf, 16), int(sub, 16), reg, int(mask, 16), int(value, 16)))
        groups.append(frozenset(tests))
    return frozenset(groups)


def xed_cpuid(x):
    return frozenset(frozenset(t[1:] for t in g) for g in x.cpuid)


def rex2_legacy(raw, mode):
    """The same instruction with REX2 replaced by REX and the 0F escape."""
    lay = layout(raw, mode)
    payload = raw[lay.at + 1]
    rex = payload & 0x0F
    out = raw[:lay.at] + (bytes([0x40 | rex]) if rex else b"")
    out += (b"\x0f" if payload & 0x80 else b"") + raw[lay.at + 2:]
    return out


def needs_n3(iclass, nd, nf):
    base = re.sub(r"(ZU)$", "", iclass)
    if base in CONDITIONAL_N3:
        return bool(nd or nf)
    return base in ALWAYS_N3 or base.startswith(("CCMP", "CTEST", "CMOV", "CFCMOV", "SET"))


