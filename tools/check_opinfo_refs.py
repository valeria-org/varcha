"""Compare Varcha's APX, AVX10.2 and AVX10.3 forms with Intel XED and LLVM 21.

A second reference for the canonical encoding and the `op_info` metadata
of the forms that iced predates. See backends/x86/OPINFO.md#apx-and-avx102
for the method, the reviewed classes and the reproduction steps.

All references are read at run time; nothing here enters the product:

* the `opinfo_refs` example of varcha-x86 lists one row per mode (default
  profiles of 16-, 32- and 64-bit code), form ID and operand shape with
  the canonical bytes and every `OpInfo` field, and with `--decode` reads
  bytes back;
* the test-only adapter `tools/xed_opinfo.c`, linked to the pinned XED
  65b44abb kit, decodes and re-encodes bytes;
* `llvm-mc` 21 disassembles them and shows LLVM's own encoding;
* the JSON dump of LLVM 21.1.0's X86 TableGen records gives the record
  fields;
* the pinned iced tree's Mnemonic enum names the forms iced predates.

The forms are those Varcha, XED's CPUID records or LLVM's predicates call
APX or AVX10.2, Varcha's AVX10.3 forms and every form whose mnemonic iced
lacks. For each row both references decode the bytes, re-encode
them, and decode single-field variants (W, ModRM.reg, writemask,
zeroing, EVEX.b, LOCK). Every difference must belong to a reviewed class
with the pinned count; a REX2 form whose legacy twin shows the same
difference with the same reference inherits it.

    cargo build --release -p varcha-x86 --all-features --example opinfo_refs
    python3 -I -B tools/check_opinfo_refs.py --varcha target/release/examples/opinfo_refs \\
        --xed target/a5ref/xed_opinfo --llvm-mc llvm-mc-21 --tablegen target/a5ref/x86-21.json \\
        --iced ../iced
"""

import argparse
import json
import re
import subprocess
from collections import Counter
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
    alias_probe: bool = False
    xed_w: str = ""
    zeroing_probe: str = ""
    referenced: bool = False
    llvm_misread: str = ""

    @property
    def key(self):
        return f"{self.mode}:{self.code:#x}:{self.shape}"


def load_varcha(text):
    rows = []
    lines = text.splitlines()
    header = lines[0].split("\t")
    for line in lines[1:]:
        v = dict(zip(header, line.split("\t")))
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
                k = lay.opcode_at + 1
                out["reg"] = with_bits(raw, k, 0x08, (raw[k] ^ 0x08) & 0x08)
            return out
        e = evex_fields(raw, lay)
        if e["aaa"] == 0:
            out["k"] = with_bits(raw, p2, 0x07, 1)
            out["kz"] = with_bits(raw, p2, 0x87, 0x81)
        else:
            out["kz"] = with_bits(raw, p2, 0x80, 0x80)
        if e["b"] == 0:
            out["b"] = with_bits(raw, p2, 0x10, 0x10)
    elif lay.kind == "vex3":
        out["w"] = with_bits(raw, lay.at + 2, 0x80, (raw[lay.at + 2] ^ 0x80) & 0x80)
    elif lay.kind == "rex2":
        out["w"] = with_bits(raw, lay.at + 1, 0x08, (raw[lay.at + 1] ^ 0x08) & 0x08)
    elif lay.kind == "rex":
        out["w"] = with_bits(raw, lay.at, 0x08, (raw[lay.at] ^ 0x08) & 0x08)
    if row.shape == "mem" and lay.kind in ("rex2", "rex", "legacy"):
        out["lock"] = b"\xf0" + raw
    if has_modrm(row):
        k = opcode_byte(raw, row.mode) + 1
        out["reg"] = with_bits(raw, k, 0x08, (raw[k] ^ 0x08) & 0x08)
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
    encoded: tuple = ()     # LLVM's bytes, None for a fixup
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
                   tuple(None if x.strip() == "A" else int(x, 16)
                         for x in m.group(2).split(",") if x), None]
            insts.append(cur)
            continue
        m = re.match(r"\s*# <MCInst #\d+ (\w+)", line)
        if m and cur is not None and cur[2] is None:
            cur[2] = m.group(1)
    result, k = {}, 0
    for n, h in enumerate(hexes):
        seg = []
        while insts[k][1] != tuple(sentinel):
            seg.append(insts[k])
            k += 1
        k += 1
        if len(seg) == 1 and n not in warned:
            result[h] = Llvm(True, seg[0][2], seg[0][0], seg[0][1], 1)
        else:
            result[h] = Llvm(False, seg[0][2] if seg else "", seg[0][0] if seg else "",
                             (), len(seg))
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
    if rid == 389:   # Register::BSR0, the ACE block scale register
        return "BSR0"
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


LLVM_REG = {"TILEPair": "Tile", "GR8": "Gpr8", "GR16": "Gpr16", "GR32": "Gpr32", "GR64": "Gpr64", "VR128": "Xmm",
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


def llvm_pieces(rec):
    """The Intel AsmString's operands in order: (name or None, type or
    literal). Literal registers such as `cl` keep their text. The
    writemask, rounding, condition and default-flags operands are dropped."""
    types = {}
    for dag in (rec["OutOperandList"], rec["InOperandList"]):
        for arg, name in dag["args"]:
            types[name] = defname(arg)
    asm = intel_variant(rec["AsmString"])
    text = asm.split("\t", 1)[1] if "\t" in asm else ""
    depth, pieces, cur = 0, [], ""
    for ch in text:
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        if ch == "," and depth == 0:
            pieces.append(cur)
            cur = ""
        else:
            cur += ch
    pieces.append(cur)
    out = []
    for piece in (p.strip() for p in pieces):
        names = [n for n in re.findall(r"\$\{?(\w+)", piece) if n != "mask" and
                 types.get(n) not in (None, "AVX512RC", "ccode", "cflags")]
        if names:
            out.append((names[0], types[names[0]]))
        elif re.fullmatch(r"[a-z]+\d*[bwd]?|st\(\d\)", piece) and (
                gpr_class(piece) or piece.startswith(("st", "xmm0"))):
            out.append((None, piece))
        elif piece == "1":
            out.append((None, "1"))
    return out


def llvm_operands(rec):
    """Ordered operand kinds of the Intel AsmString."""
    out = []
    for name, t in llvm_pieces(rec):
        if name is None:
            out.append(("one",) if t == "1" else ("fixed", xed_class(t.upper())))
            continue
        k = llvm_type(t)
        out.append(k if k else ("?" + t,))
    return out


def llvm_access(rec):
    """Read and write per Intel-order operand, from the record's outs, ins
    and tied-operand constraints. None for literal registers, which the
    record lists only among its implicit uses and definitions."""
    outs = {name for _, name in rec["OutOperandList"]["args"]}
    ins = {name for _, name in rec["InOperandList"]["args"]}
    read, written = set(ins), set(outs)
    for a, b in re.findall(r"\$(\w+)\s*=\s*\$(\w+)", rec["Constraints"]):
        if a in outs or b in outs:
            read |= {a, b}
            written |= {a, b}
    return [(None, None, None) if name is None else
            (name in read, name in written, llvm_type(t)) for name, t in llvm_pieces(rec)]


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


# ------------------------------------------------------------- comparison

@dataclass
class Obs:
    field: str
    ref: str
    ours: object
    theirs: object
    reason: str = None


def opcode_byte(raw, mode):
    """Offset of the opcode byte after prefixes and legacy escapes."""
    lay = layout(raw, mode)
    k = lay.opcode_at
    if lay.kind in ("legacy", "rex") and raw[k] == 0x0F:
        k += 2 if raw[k + 1] in (0x38, 0x3A) else 1
    return k


def shape_of(x):
    """XED's operands without immediates: register names and widths."""
    return [(o.name, o.reg, o.bits) for o in x.operands if not o.name.startswith("IMM")]


def subkind(ours, theirs, mode, x):
    """How an equivalent encoding chosen by a reference differs."""
    if x is not None and x.iform.endswith("_MOVZXC"):
        return "movzxc"
    a, b = opcode_byte(ours, mode), opcode_byte(theirs, mode)
    oa, ob = ours[a], theirs[b]
    ma = ours[a + 1] if a + 1 < len(ours) else None
    mb = theirs[b + 1] if b + 1 < len(theirs) else None
    pa, pb = ours[:a], theirs[:b]
    if oa == ob and ours[a:] == theirs[b:]:
        if sorted(pa) == sorted(pb):
            return "prefix-order"
        if 0xF0 in pb and 0xF0 not in pa:
            return "implicit-lock"
        if [p for p in pa if p != 0x66] == list(pb):
            return "ignored-66"
        rex_a = [p for p in pa if 0x40 <= p <= 0x4F]
        rex_b = [p for p in pb if 0x40 <= p <= 0x4F]
        if [p for p in pa if not 0x40 <= p <= 0x4F] == [p for p in pb if not 0x40 <= p <= 0x4F]:
            wa = rex_a[0] & 8 if rex_a else 0
            wb = rex_b[0] & 8 if rex_b else 0
            if wa != wb and (rex_a[0] if rex_a else 0x40) | 8 == (rex_b[0] if rex_b else 0x40) | 8:
                return "ignored-w"
        return "prefixes"
    if oa in (0xC0, 0xC1) and ob in (0xD0, 0xD1):
        return "count-one"
    if oa == ob and ours[a + 2:] == theirs[b + 2:] and ma is not None and mb is not None:
        if ma ^ mb == (ma ^ mb) & 0x38:
            return "alias-group"
        if ma ^ mb == (ma ^ mb) & 0x07:
            return "modrm-rm"
    if oa != ob and ma is not None and mb is not None and ma >= 0xC0 and \
            mb == 0xC0 | (ma & 7) << 3 | (ma >> 3) & 7:
        return "direction"
    if len(theirs) < len(ours) and ob & 0xF0 in (0x50, 0x90, 0xB0):
        return "short-form"
    if oa in (0xDC, 0xDD, 0xDE, 0xDF) and ob in (0xD8, 0xD9, 0xDD):
        return "x87-alias"
    return "other-opcode"


def listing(text):
    """Varcha's Intel listing without the implicit LOCK of XCHG and the
    SAL spelling of SHL."""
    text = re.sub(r"^lock (xchg )", r"\1", text)
    return re.sub(r"^(\{\w+\} )?sal ", r"\1shl ", text)


def bytes_obs(row, ref, theirs, ctx, pattern=None):
    """Reason for a reference encoding that differs from Varcha's bytes.
    `pattern` is LLVM's encoding with None for fixup bytes."""
    mode, ours = row.mode, row.raw
    prefix = []
    if row.encoding == "Rex2":
        ours = rex2_legacy(row.raw, mode)
        prefix.append("rex2-identity")
        if theirs == ours or pattern is not None and llvm_bytes_match(ours, pattern):
            return "rex2-identity"
    tag = lambda name: "+".join(prefix + [name])
    x, y = row.xed, ctx.xed_alt.get((mode, theirs.hex()))
    if ref == "xed" and y is not None and y.ok and x.ok and y.iclass != x.iclass:
        return "xed-encoder-other-iclass"
    v = ctx.varcha_alt.get((mode, theirs.hex()))
    if x.ok and y is not None and y.ok and x.iform.endswith("_ZU") and \
            not y.iform.endswith("_ZU"):
        return f"{ref}-encoder-drops-zu"
    equivalent = x.ok and y is not None and y.ok and y.length == len(theirs) and \
        y.iclass == x.iclass and shape_of(y) == shape_of(x) and v is not None and \
        v[0] == "ok" and v[3] == "true" and listing(v[4]) == listing(row.text)
    if equivalent:
        return tag("equivalent:" + subkind(ours, theirs, mode, x))
    lv = row.llvm
    if ref == "llvm":
        if lv.name in ("PUSHP64r", "POPP64r") and not row.raw[layout(row.raw, mode).at + 1] & 8:
            return "llvm-ppx-without-w"
        if row.encoding == "Rex2" and row.prefix in ("P66", "PF3", "PF2"):
            need = {"P66": 0x66, "PF3": 0xF3, "PF2": 0xF2}[row.prefix]
            if need not in theirs[:opcode_byte(theirs, mode)]:
                return "llvm-rex2-mandatory-prefix"
        if 0x66 in ours[:opcode_byte(ours, mode)] and \
                0x66 not in theirs[:opcode_byte(theirs, mode)]:
            return "llvm-drops-operand-size"
    return None


def llvm_bytes_match(ours, theirs):
    return len(ours) == len(theirs) and all(t is None or t == o for o, t in zip(ours, theirs))


def xed_w(row, x, probe):
    """W0, W1 or Ignored from XED: the bit is ignored if flipping it gives
    the same IFORM and operands."""
    cur = "W1" if x.f("REXW") else "W0"
    if probe is None or not probe.ok:
        return cur
    shape = lambda d: (d.iform, [(o.name, o.bits, o.reg) for o in d.operands
                                 if o.visibility != "SUPPRESSED"])
    return "Ignored" if shape(probe) == shape(x) else cur


def llvm_w(rec):
    if rec["IgnoresW"]:
        return "Ignored"
    return "W1" if rec["hasREX_W"] else "W0"


def xed_l(x):
    if x.f("VL_IGN"):
        return "Ignored"
    return {0: "L128", 1: "L256", 2: "L512"}.get(x.f("VL"), "?")


def llvm_l(rec):
    if rec["ignoresVEX_L"]:
        return "Ignored"
    if rec["hasEVEX_L2"]:
        return "L512"
    return "L256" if rec["hasVEX_L"] else "L128"


TRACKED = 0x8D5 | 0x400 | 0x200 | 0x40000   # OSZAPC, DF, IF and AC at EFLAGS positions
XED_ACTION = {"R": (1, 0), "W": (0, 1), "RW": (1, 1), "CR": (1, 0), "CW": (0, 1), "RCW": (1, 1),
              "CRW": (1, 1)}


def compare(row, ctx):
    """Observations of one Varcha row against both references."""
    out = []
    x, lv = row.xed, row.llvm
    rec = ctx.tg.get(lv.name) if lv.ok else None
    full_x = x.ok and x.length == len(row.raw)
    evex = row.encoding == "Evex"
    apx_evex = evex and row.cls == "apx"
    mem = row.shape == "mem"
    xp = {k: ctx.xed_alt[(row.mode, p.hex())] for k, p in row.probes.items()}
    lp = {k: ctx.llvm_alt[row.mode][p.hex()] for k, p in row.probes.items()}

    def field(name, ours, ref, theirs, reason=None):
        out.append(Obs(name, ref, ours, theirs, reason))

    field("decode", True, "xed", full_x)
    field("decode", True, "llvm", rec is not None)
    row.referenced = full_x or rec is not None and row.mnemonic not in ZHAOXIN

    # Encoding: each reference re-encodes the instruction it decoded.
    if full_x:
        if x.encoded.startswith("!"):
            reason = "xed-encoder-evex16" if row.mode == 16 and evex else \
                "xed-encoder-movzxc" if x.iform.endswith("_MOVZXC") else None
            field("bytes", row.raw.hex(), "xed", x.encoded, reason)
        elif x.encoded == row.raw.hex():
            field("bytes", row.raw.hex(), "xed", x.encoded)
        else:
            field("bytes", row.raw.hex(), "xed", x.encoded,
                  bytes_obs(row, "xed", bytes.fromhex(x.encoded), ctx))
    if rec is not None:
        shown = "".join("AA" if b is None else f"{b:02x}" for b in lv.encoded)
        if llvm_bytes_match(row.raw, lv.encoded):
            field("bytes", row.raw.hex(), "llvm", row.raw.hex())
        else:
            filled = bytes(0 if b is None else b for b in lv.encoded)
            reason = bytes_obs(row, "llvm", filled, ctx, lv.encoded)
            if reason in LLVM_MISREADS:
                row.llvm_misread = reason
            field("bytes", row.raw.hex(), "llvm", shown, reason)

    # Encoding fields.
    if full_x:
        enc = "Rex2" if x.f("REX2") else XED_ENCODING[x.f("VEXVALID")]
        field("encoding", row.encoding, "xed", enc)
        field("map", VARCHA_MAP[row.map], "xed", x.f("MAP"))
        if row.encoding in ("Vex", "Evex"):
            ours = VARCHA_PP.get(row.prefix)
            if ours is None:   # operand-size forms: pp is 0, or 66 for o16
                ours = 1 if row.operand_size == "16" else 0
            field("pp", ours, "xed", XED_PP[x.f("VEX_PREFIX")])
        embedded = any(k.endswith(", Opcode)") for k in row.operands)
        field("opcode", row.opcode, "xed", x.f("NOMINAL_OPCODE") & (0xF8 if embedded else 0xFF))
        if row.operand_size != "-":
            field("operand_size", int(row.operand_size), "xed", {1: 16, 2: 32, 3: 64}[x.f("EOSZ")])
        if row.w != "-":
            row.xed_w = xed_w(row, x, xp.get("w"))
            field("w", row.w, "xed", row.xed_w)
        elif x.f("REXW"):
            field("w", "-", "xed", "W1")
        if row.encoding in ("Vex", "Evex") and not apx_evex:
            field("l", row.l, "xed", xed_l(x))
        elif apx_evex:
            field("l", row.l, "xed", "L128" if x.f("VL") == 0 else "?")
        p = xp.get("reg")
        if p is not None:
            selects = not p.ok or p.iclass != x.iclass or p.iform != x.iform
            v = ctx.varcha_alt.get((row.mode, row.probes["reg"].hex()))
            row.alias_probe = v is not None and v[0] == "ok" and v[3] == "true" and \
                int(v[2], 16) != row.code and v[4] == row.text
            field("group", row.group != "-", "xed", selects)
    if rec is not None:
        enc = LLVM_ENCODING[defname(rec["OpEnc"])]
        if defname(rec["explicitOpPrefix"]) == "ExplicitREX2":
            enc = "Rex2"
        field("encoding", row.encoding, "llvm", enc,
              "rex2-identity" if row.encoding == "Rex2" and enc == "Legacy" else None)
        field("map", VARCHA_MAP[row.map], "llvm", LLVM_MAP.get(defname(rec["OpMap"]), "?"))
        size = defname(rec["OpSize"])
        if row.encoding in ("Vex", "Evex"):
            ours = VARCHA_PP.get(row.prefix)
            if ours is None:
                ours = 1 if row.operand_size == "16" else 0
            field("pp", ours, "llvm", LLVM_PP.get(defname(rec["OpPrefix"]), "?"))
        else:   # 66 as an operand size is OpSize16, not a mandatory prefix
            field("pp", VARCHA_PP.get(row.prefix, 0), "llvm",
                  LLVM_PP.get(defname(rec["OpPrefix"]), "?"))
        if row.operand_size != "-":
            theirs = 64 if rec["hasREX_W"] else {"OpSize16": 16, "OpSize32": 32}.get(size)
            if theirs is not None:
                field("operand_size", int(row.operand_size), "llvm", theirs)
        opcode = bits_value(rec["Opcode"])
        form = defname(rec["Form"])
        field("opcode", row.opcode & 0xF0 if form.endswith("CC") else row.opcode, "llvm", opcode)
        m = re.fullmatch(r"MRM(\d)[rmX]", form)
        fixed = re.fullmatch(r"MRM_([0-9A-F]{2})", form)
        group = m.group(1) if m else str(int(fixed.group(1), 16) >> 3 & 7) if fixed else "-"
        field("group", row.group, "llvm", group)
        if fixed:
            field("rm_group", row.rm_group, "llvm", str(int(fixed.group(1), 16) & 7))
        if row.encoding in ("Vex", "Evex"):
            if row.w != "-":
                # The disassembler decides: the same record for both values
                # of W means LLVM ignores it.
                p = lp.get("w")
                if p is None:
                    theirs = llvm_w(rec)
                elif p.ok and p.name == lv.name:
                    theirs = "Ignored"
                else:
                    theirs = "W1" if evex_fields(row.raw, layout(row.raw, row.mode))["w"] or \
                        layout(row.raw, row.mode).kind == "vex3" and row.raw[
                            layout(row.raw, row.mode).at + 2] & 0x80 else "W0"
                field("w", row.w, "llvm", theirs)
            if not apx_evex:
                field("l", row.l, "llvm", llvm_l(rec))

    # Operand kinds, in order.
    ours = [varcha_kind(k) for k in row.operands]
    if full_x:
        theirs = xed_kinds(x)
        ok = len(ours) == len(theirs) and all(
            kinds_match(a, b, row.shape) for a, b in zip(ours, theirs))
        field("operands", ours, "xed", ours if ok else theirs)
    if rec is not None:
        theirs = llvm_operands(rec)
        field("operands", ours, "llvm", ours if llvm_kinds_ok(ours, theirs, row.shape) else theirs)

    # Memory width.
    if mem and full_x:
        field("memory_bits", row.memory_bits, "xed", x.memory_bytes * 8)
    if mem and rec is not None:
        widths = [LLVM_MEM_BITS[t] for t in (defname(a) for a, _ in rec["InOperandList"]["args"])
                  if t in LLVM_MEM_BITS]
        if widths:
            field("memory_bits", row.memory_bits, "llvm", widths[0])

    # EVEX decorators, from single-field variants.
    if evex and not apx_evex:
        decorators(row, field, x if full_x else None, rec, xp, lp, ctx.tg, ctx.varcha_alt)

    # Prefix properties of the memory form and privilege, from XED attributes.
    if full_x:
        if mem:
            lk = xp.get("lock")
            locked = lk is not None and lk.ok and lk.iclass.startswith(x.iclass) and \
                lk.length == len(row.raw) + 1
            attrs = x.attributes | (lk.attributes if locked else frozenset())
            field("lock", "lock" in row.flags, "xed", locked)
            field("xacquire", "xacquire" in row.flags, "xed", "HLE_ACQ_ABLE" in attrs)
            field("xrelease", "xrelease" in row.flags, "xed", "HLE_REL_ABLE" in attrs)
        field("cpl0", "cpl0" in row.flags, "xed", "RING0" in x.attributes)
        field("ndd", "ndd" in row.flags, "xed", "APX_NDD" in x.attributes)
        field("nf", "nf" in row.flags, "xed", "APX_NF" in x.attributes)
        field("zu", "zu" in row.flags, "xed", x.iform.endswith("_ZU") or "ZU" in x.iclass)
    if rec is not None:
        name = lv.name
        field("ndd", "ndd" in row.flags, "llvm", bool(re.search(r"_ND(_|$)", name)))
        field("nf", "nf" in row.flags, "llvm", bool(re.search(r"_NF(_|$)", name)))
        field("zu", "zu" in row.flags, "llvm", "ZU" in name)

    # CPUID.
    ours = varcha_cpuid(row.cpuid)
    if full_x:
        theirs = xed_cpuid(x)
        field("cpuid", fmt_cpuid(ours), "xed", fmt_cpuid(theirs),
              None if ours == theirs else reason_cpuid(row, x, ours, theirs))
    if rec is not None:
        preds = {defname(p) for p in rec["Predicates"]}
        apx = bool(ours) and all(APX_F in g for g in ours)
        v2 = bool(ours) and all(any(t[0] == 0x24 and t[3] == 0xFF and t[4] == 2 for t in g)
                                for g in ours if not any(t[:2] == (0x24, 1) for t in g))
        if preds & LLVM_APX:
            field("cpuid", "APX_F", "llvm", "APX_F" if apx else fmt_cpuid(ours))
        if preds & LLVM_AVX10_2:
            field("cpuid", "AVX10.2", "llvm", "AVX10.2" if v2 else fmt_cpuid(ours))

    # Valid modes: 64-bit-only forms mean something else to XED in 32-bit code.
    if row.mode == 64 and row.modes == 4 and full_x:
        y = ctx.xed_alt.get((32, row.raw.hex()))
        same = y is not None and y.ok and y.length == len(row.raw) and y.iform == x.iform
        field("modes", "64", "xed", "16/32/64" if same else "64")

    # RFLAGS read and changed: OF, SF, ZF, AF, PF, CF, DF, IF and AC.
    if full_x:
        xr, xw, xu = x.rflags
        field("rflags", (hex(row.flags_read & TRACKED), hex(row.flags_changed & TRACKED)), "xed",
              (hex(xr & TRACKED), hex((xw | xu) & TRACKED)))
    if rec is not None:
        uses = any(defname(u) == "EFLAGS" for u in rec["Uses"])
        defs = any(defname(d) == "EFLAGS" for d in rec["Defs"])
        field("rflags", (bool(row.flags_read & TRACKED), bool(row.flags_changed & TRACKED)),
              "llvm", (uses, defs))

    # Explicit operand access.
    n = len(row.operands)
    ours = tuple((row.reads >> k & 1, row.writes >> k & 1) for k in range(n))
    if full_x:
        listed = [o for o in x.operands if o.visibility != "SUPPRESSED" and o.nonterminal != "MASK1"]
        if len(listed) == n:
            field("access", ours, "xed", tuple(XED_ACTION.get(o.action, (9, 9)) for o in listed))
    if rec is not None:
        acc = llvm_access(rec)
        if len(acc) == n:
            theirs = tuple(ours[k] if kind in (("m",), None) else (int(r), int(w))
                           for k, (r, w, kind) in enumerate(acc))
            field("access", ours, "llvm", theirs)
    return out


def fmt_cpuid(groups):
    return "|".join(sorted(",".join(f"{l:x}.{s:x}.{r}.{m:x}={v:x}" for l, s, r, m, v in sorted(g))
                           for g in groups)) or "-"


def decorators(row, field, x, rec, xp, lp, tg, varcha_alt):
    mem = row.shape == "mem"
    xk, xkz, xb = xp.get("k"), xp.get("kz"), xp.get("b")
    lk, lkz, lb = lp.get("k"), lp.get("kz"), lp.get("b")
    lrec = lambda l: tg.get(l.name) if l is not None and l.ok else None
    if x is not None:
        same = lambda p: p is not None and p.ok and p.iclass == x.iclass
        if "mask-required" not in row.flags:
            field("mask", "mask" in row.flags, "xed",
                  same(xk) if xk is not None else "MASKOP_EVEX" in x.attributes)
        field("zeroing", "zeroing" in row.flags, "xed", same(xkz) and xkz.f("ZEROING") == 1)
        v = varcha_alt.get((row.mode, row.probes["kz"].hex())) if "kz" in row.probes else None
        row.zeroing_probe = v[3] if v and v[0] == "ok" else ""
        if mem:
            field("broadcast", row.broadcast_bits, "xed",
                  xb.memory_bytes * 8 if same(xb) and xb.f("BCAST") else 0)
        elif xb is not None:
            own = same(xb) and xb.iform == x.iform
            field("rounding", "rounding" in row.flags, "xed", own and xb.f("ROUNDC") != 0)
            field("sae", "sae" in row.flags, "xed",
                  own and xb.f("SAE") == 1 and xb.f("ROUNDC") == 0)
    if rec is not None:
        rk, rkz, rb = lrec(lk), lrec(lkz), lrec(lb)
        if "mask-required" not in row.flags:
            field("mask", "mask" in row.flags, "llvm",
                  bool(rk and rk["hasEVEX_K"]) if lk is not None else bool(rec["hasEVEX_K"]))
        field("zeroing", "zeroing" in row.flags, "llvm", bool(rkz and rkz["hasEVEX_Z"]))
        if mem:
            field("broadcast", row.broadcast_bits, "llvm",
                  rb["CD8_EltSize"] * 8 if rb and rb["hasEVEX_B"] else 0)
        elif lb is not None:
            own = bool(rb) and re.sub(r"(rri?)b", r"\1", lb.name, count=1) == rec["!name"]
            field("rounding", "rounding" in row.flags, "llvm", own and bool(rb["hasEVEX_RC"]))
            field("sae", "sae" in row.flags, "llvm",
                  own and bool(rb["hasEVEX_B"]) and not rb["hasEVEX_RC"])


def reason_cpuid(row, x, ours, theirs):
    if row.encoding == "Rex2":
        expected = frozenset(frozenset(g | {APX_F}) for g in theirs) or frozenset({frozenset({APX_F})})
        if ours == expected:
            return "rex2-adds-apx-f"
    nd, nf = x.f("ND"), x.f("NF")
    toggled = frozenset(frozenset(g ^ {NCI}) if APX_F in g else g for g in theirs)
    if ours == toggled and all((NCI in g) == needs_n3(x.iclass, nd, nf) for g in ours if APX_F in g):
        return "apx-nci-intel-table"
    return None


def with_apx(cpuid):
    """Varcha's REX2 rule: APX_F added to each legacy alternative."""
    groups = varcha_cpuid(cpuid)
    return frozenset(frozenset(g | {APX_F}) for g in groups) or frozenset({frozenset({APX_F})})


LLVM_MISREADS = {"llvm-ppx-without-w", "llvm-rex2-mandatory-prefix", "llvm-drops-operand-size"}


def classify(row, obs, twin_obs):
    """The reviewed reason of one difference, or None."""
    if obs.reason:
        return obs.reason
    if obs.ref == "llvm" and row.llvm_misread:
        return row.llvm_misread
    if twin_obs is not None and (obs.ours, obs.theirs) == twin_obs:
        return "legacy-inherited"
    return RULES.get((obs.field, obs.ref), lambda r, o: None)(row, obs)


# Zhaoxin PHE2, PMM2, RNG2 and GMI forms. Neither reference has them; iced
# has five under older names (VENDOR.md), and SM2 has no reference here.
ZHAOXIN = {"montmul2", "xmodexp", "xrng2", "xsha384", "sm2", "sm3", "sm4"}
# AMX-TRANSPOSE and AMX-TF32 forms, which the XED kit does not have.
AMX_NOT_IN_XED = ("t2rpntlvw", "ttransposed", "ttdp", "tconjt", "ttcmm", "ttmmultf32ps",
                  "tmmultf32ps")


def rule_access(row, o):
    # CCMPF and CTESTF never compare: the flags take the default values.
    if row.mnemonic in ("ccmpf", "ctestf"):
        return "ccmp-false-source"
    if o.ref == "xed" and row.mnemonic.startswith("prefetch"):
        return "prefetch-address-only"
    return None


def rule_decode(row, o):
    if row.mnemonic in ZHAOXIN:
        return "no-zhaoxin-reference"
    if o.ref == "xed" and row.mnemonic.startswith(AMX_NOT_IN_XED):
        return "xed-lacks-amx-transpose-tf32"
    if o.ref != "llvm":
        return None
    if row.cls == "avx10.3":
        return "llvm-predates-avx10.3"
    if row.cls == "post-iced" and row.encoding != "Rex2":
        return "llvm-predates-extension"
    lay = layout(row.raw, row.mode)
    op = row.raw[lay.opcode_at]
    modrm = row.raw[lay.opcode_at + 1] if lay.opcode_at + 1 < len(row.raw) else 0
    reg = modrm >> 3 & 7
    if row.encoding == "Rex2":
        return "llvm-rejects-rex2"
    if "nf" in row.flags and "zu" in row.flags:
        return "llvm-lacks-nf-zu"
    if op in (0xF6, 0xF7) and reg == 1:
        return "llvm-lacks-test-alias"
    if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and reg == 6:
        return "llvm-lacks-sal-alias"
    return None


def rule_rflags(row, o):
    m = row.mnemonic
    if m.startswith(("ccmp", "ctest")):
        if m in ("ccmpt", "ccmpf", "ctestt", "ctestf"):
            # Always true or false: no flag decides the comparison.
            return "ccmp-constant-condition" if o.ref == "llvm" else None
        # XED's flag records leave out the read of the source condition.
        return "xed-ccmp-condition-read" if o.ref == "xed" else None
    if o.ref == "llvm" and m in ("invept", "invvpid"):
        return "llvm-vmx-flags"
    return None


def rule_zeroing(row, o):
    # The form's register destination takes {z}. A memory destination
    # forbids it, and Varcha's reader marks that variant unavailable too.
    if row.shape == "mem" and o.ours and not o.theirs and row.zeroing_probe == "false":
        return "zeroing-memory-destination"
    return None


def rule_group(row, o):
    # The reference reads another ModRM.reg value as the same operation,
    # Varcha as an alias with its own form ID and the same listing.
    return "alias-group" if row.alias_probe else None


def llvm_kinds_ok(ours, theirs, shape):
    return len(ours) == len(theirs) and all(
        kinds_match((a[0], a[1]) if a[0] == "r" else a, b, shape) or
        (a[0] == "rm" and b[0] in ("r", "m")) or
        (a[0] in ("imm", "rel") and b[0] == a[0]) or (a[0] == "fixed" and b == ("r", a[1]))
        for a, b in zip(ours, theirs))


def rule_operands(row, o):
    ours, theirs = o.ours, o.theirs
    if o.ref == "llvm" and ours and ours[-1] == ("one",) and \
            llvm_kinds_ok(ours[:-1], theirs, row.shape):
        return "llvm-shift-one"
    if o.ref == "llvm" and row.llvm.name in ("PUSHP64r", "POPP64r"):
        return "llvm-ppx-without-w"
    if o.ref == "llvm" and ours == [("abs",)] and theirs == [("imm", 64)]:
        return "llvm-absolute-immediate"
    return None


RULES = {
    ("access", "xed"): rule_access,
    ("access", "llvm"): rule_access,
    ("decode", "xed"): rule_decode,
    ("decode", "llvm"): rule_decode,
    ("group", "xed"): rule_group,
    ("rflags", "xed"): rule_rflags,
    ("rflags", "llvm"): rule_rflags,
    ("operands", "llvm"): rule_operands,
    ("operands", "xed"): rule_operands,
    ("zeroing", "xed"): rule_zeroing,
    ("l", "llvm"): lambda r, o: "llvm-comxsh-length"
    if r.mnemonic in ("vcomxsh", "vucomxsh") and o.ours == "Ignored" and o.theirs == "L128"
    else None,
    ("memory_bits", "llvm"): lambda r, o: "llvm-movzxc-store-width"
    if r.mnemonic in ("vmovw", "vmovd") and r.op_code_string.endswith(("7E /r", "D6 /r")) else None,
    ("ndd", "xed"): lambda r, o: "push2-pop2-nd" if r.mnemonic in ("push2", "push2p", "pop2", "pop2p")
    else None,
    ("w", "llvm"): lambda r, o: "llvm-rejects-ignored-w"
    if o.ours == "Ignored" == r.xed_w and o.theirs in ("W0", "W1") else
    "llvm-ignores-w" if r.mnemonic == "tconjtcmmimfp16ps" and o.theirs == "Ignored" else None,
    ("bytes", "llvm"): lambda r, o: "no-zhaoxin-reference" if r.mnemonic in ZHAOXIN else None,
    ("pp", "llvm"): lambda r, o: "no-zhaoxin-reference" if r.mnemonic in ZHAOXIN else None,
    ("memory_bits", "xed"): lambda r, o: "prefetch-address-only"
    if r.mnemonic.startswith("prefetch") and o.theirs == 512 else None,
    ("cpuid", "llvm"): lambda r, o: "llvm-avx10.2-predicate"
    if r.xed.ok and xed_cpuid(r.xed) == varcha_cpuid(r.cpuid) else None,
}


class Ledger:
    def __init__(self):
        self.agree = Counter()
        self.reviewed = Counter()
        self.examples = {}
        self.lines = []

    def add(self, row, o, reason):
        if o.ours == o.theirs and not o.reason:
            self.agree[(o.field, o.ref)] += 1
            return
        key = (o.field, o.ref, reason or "OPEN")
        self.reviewed[key] += 1
        self.examples.setdefault(key, (row, o.ours, o.theirs))
        self.lines.append((row.key, o.field, o.ref, reason or "OPEN", row.raw.hex(), row.text,
                           str(o.ours), str(o.theirs)))


# ---------------------------------------------------------------- driver

def run_varcha(binary, inputs):
    text = "".join(f"{m} {h}\n" for m, h in inputs)
    out = subprocess.run([binary, "--decode"], input=text, capture_output=True, text=True,
                         check=True).stdout
    result = {}
    for line in out.splitlines():
        v = line.split("\t")
        result[(int(v[0]), v[1])] = v[2:]
    return result


@dataclass
class Context:
    tg: dict
    xed_alt: dict
    llvm_alt: dict
    varcha_alt: dict


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--varcha", required=True, help="the built opinfo_refs example")
    ap.add_argument("--xed", required=True, help="the built tools/xed_opinfo.c adapter")
    ap.add_argument("--llvm-mc", default="llvm-mc-21")
    ap.add_argument("--tablegen", required=True, help="llvm-tblgen -dump-json output for X86.td")
    ap.add_argument("--iced", required=True,
                    help="the pinned iced tree: forms whose mnemonic it lacks are compared too")
    ap.add_argument("--details", action="store_true", help="print every difference")
    ap.add_argument("--rows", help="write one TSV line per difference")
    ap.add_argument("--encoder-details",
                    help="output of check_encoder --details: also check its 70 other valid choices")
    args = ap.parse_args()
    if args.encoder_details:
        alternatives(args)

    dump = subprocess.run([args.varcha], capture_output=True, text=True, check=True).stdout
    rows = load_varcha(dump)
    by_key = {(r.mode, r.code, r.shape): r for r in rows}
    # First pass: what each reference makes of every row.
    xed = run_xed(args.xed, sorted({(r.mode, r.raw.hex()) for r in rows}))
    llvm = {m: run_llvm(args.llvm_mc, m, sorted({r.raw.hex() for r in rows if r.mode == m}))
            for m in (16, 32, 64)}
    with open(args.tablegen, encoding="utf-8") as f:
        tg = json.load(f)
    for r in rows:
        r.xed = xed[(r.mode, r.raw.hex())]
        r.llvm = llvm[r.mode][r.raw.hex()]
    selected = select(rows, tg, iced_mnemonics(args.iced))
    sel = [r for r in rows if (r.mode, r.code) in selected]

    # REX2 forms and their legacy twins.
    legacy = {(64, rex2_legacy(r.raw, 64).hex()) for r in sel if r.encoding == "Rex2"}
    twin_of = {}
    for (m, h), v in run_varcha(args.varcha, sorted(legacy)).items():
        if v[0] == "ok" and int(v[1]) == len(h) // 2:
            twin_of[h] = int(v[2], 16)
    twins = {}
    for r in sel:
        if r.encoding == "Rex2":
            code = twin_of.get(rex2_legacy(r.raw, 64).hex())
            t = by_key.get((64, code, r.shape))
            if t is not None:
                twins[r.key] = t

    # Second pass: single-field variants and the references' own encodings.
    work = sel + list({t.key: t for t in twins.values()}.values())
    for r in work:
        r.probes = probes(r)
    xin = {(r.mode, p.hex()) for r in work for p in r.probes.values()}
    xin |= {(32, r.raw.hex()) for r in work if r.mode == 64}
    xin |= {(r.mode, r.xed.encoded) for r in work if r.xed.ok and r.xed.encoded and
            not r.xed.encoded.startswith("!")}
    xin |= {(r.mode, bytes(0 if b is None else b for b in r.llvm.encoded).hex())
            for r in work if r.llvm.ok}
    xed_alt = run_xed(args.xed, sorted(xin))
    llvm_alt = {m: run_llvm(args.llvm_mc, m, sorted({p.hex() for r in work if r.mode == m
                                                     for p in r.probes.values()}))
                for m in (16, 32, 64)}
    vin = {(m, h) for m, h in xin if not h.startswith("!")}
    ctx = Context(tg, xed_alt, llvm_alt, run_varcha(args.varcha, sorted(vin)))

    ledger = Ledger()
    twin_obs = {}
    for t in {t.key: t for t in twins.values()}.values():
        for o in compare(t, ctx):
            reason = None if o.ours == o.theirs and not o.reason else classify(t, o, None)
            twin_obs[(t.key, o.field, o.ref)] = (o.ours, o.theirs, reason)
    for r in sel:
        t = twins.get(r.key)
        for o in compare(r, ctx):
            prior = twin_obs.get((t.key, o.field, o.ref)) if t is not None else None
            if o.ours == o.theirs and not o.reason:
                reason = None
            elif prior is not None and o.field == "bytes" and not o.reason and \
                    t.raw == rex2_legacy(r.raw, 64) and prior[1] == o.theirs:
                reason = "rex2-identity+" + (prior[2] or "legacy-inherited")
            elif prior is not None and o.field == "cpuid" and not o.reason and \
                    o.theirs == prior[1] and varcha_cpuid(r.cpuid) == with_apx(t.cpuid):
                reason = "rex2-adds-apx-f+legacy-inherited"
            else:
                reason = classify(r, o, prior[:2] if prior else None)
            ledger.add(r, o, reason)
    report(sel, ledger, args)


def alternatives(args):
    """The iced fixture rows where Varcha emits another valid encoding
    (backends/x86/ENCODER.md#pinned-results). Both references must read
    Varcha's bytes and iced's as the same instruction. Report which of the
    two each reference's encoder emits."""
    pat = re.compile(r"DecoderTest(\d+)\.txt:\d+ (\S+) (address-override|ignored-rc) "
                     r"raw=\[(.*?)\] iced=\[(.*?)\] output=\[(.*?)\]")
    hexs = lambda s: "".join(x.strip().zfill(2) for x in s.split(","))
    cases = []
    with open(args.encoder_details, encoding="utf-8") as f:
        for line in f:
            if m := pat.match(line):
                cases.append((int(m.group(1)), m.group(3), hexs(m.group(5)), hexs(m.group(6))))
    xed = run_xed(args.xed, sorted({(m, h) for m, _, i, o in cases for h in (i, o)}))
    llvm = {m: run_llvm(args.llvm_mc, m, sorted({h for mm, _, i, o in cases if mm == m
                                                 for h in (i, o)}))
            for m in (16, 32, 64)}
    tally = Counter()
    for mode, kind, iced, ours in cases:
        xi, xo = xed[(mode, iced)], xed[(mode, ours)]
        same = xi.ok and xo.ok and xi.iform == xo.iform and shape_of(xi) == shape_of(xo)
        xe = "fails" if xo.encoded.startswith("!") else \
            "varcha" if xo.encoded == ours else "iced" if xo.encoded == iced else \
            "equivalent" if xo.encoded.startswith("67") and kind == "address-override" and \
            subkind(bytes.fromhex(ours), bytes.fromhex(xo.encoded), mode, xo) == "direction" \
            else "other"
        li, lo = llvm[mode][iced], llvm[mode][ours]
        le = "-" if not lo.ok else "varcha" if llvm_bytes_match(bytes.fromhex(ours), lo.encoded) \
            else "iced" if llvm_bytes_match(bytes.fromhex(iced), lo.encoded) else "other"
        lsame = "rejects-iced" if not li.ok else "same" if li.name == lo.name else "differs"
        tally[(kind, mode, "xed-same" if same else "xed-differs", "xed-encodes-" + xe,
               "llvm-" + lsame, "llvm-encodes-" + le)] += 1
    print(f"Encoder alternatives: {len(cases)} iced rows")
    for key, n in sorted(tally.items()):
        print(n, *key, sep="\t")
    if tally != ALTERNATIVES:
        raise SystemExit("the encoder alternatives changed")


# Both references read the two encodings as the same instruction. Neither
# encoder emits iced's: they keep the 67h that Varcha keeps (XED emits the
# other operand direction for 9) and clear the ignored EVEX.b. XED cannot
# encode EVEX in 16-bit code.
ALTERNATIVES = {
    ("address-override", 64, "xed-same", "xed-encodes-equivalent", "llvm-same",
     "llvm-encodes-varcha"): 9,
    ("address-override", 64, "xed-same", "xed-encodes-varcha", "llvm-same",
     "llvm-encodes-varcha"): 13,
    ("ignored-rc", 16, "xed-same", "xed-encodes-fails", "llvm-rejects-iced",
     "llvm-encodes-varcha"): 16,
    ("ignored-rc", 32, "xed-same", "xed-encodes-varcha", "llvm-rejects-iced",
     "llvm-encodes-varcha"): 16,
    ("ignored-rc", 64, "xed-same", "xed-encodes-varcha", "llvm-rejects-iced",
     "llvm-encodes-varcha"): 16,
}


def iced_mnemonics(root):
    """The Mnemonic enum of the pinned iced, read as data."""
    path = f"{root}/src/rust/iced-x86/src/mnemonic.rs"
    with open(path, encoding="utf-8") as f:
        names = {m.lower() for m in re.findall(r"^\s+([A-Z][A-Za-z0-9_]*) = \d+,", f.read(), re.M)}
    if len(names) != 1894:
        raise SystemExit(f"unexpected iced mnemonic count {len(names)} in {path}")
    return names


def select(rows, tg, iced):
    """Form IDs of APX or AVX10.2 in the view of Varcha or either reference,
    Varcha's AVX10.3 forms, which iced and LLVM 21 predate too, and every
    form whose mnemonic iced lacks. The last get the class `post-iced`."""
    out = set()
    for r in rows:
        if r.cls == "other" and r.mnemonic not in iced:
            r.cls = "post-iced"
        x, lv = r.xed, r.llvm
        names = {t[0] for g in x.cpuid for t in g} if x.ok else set()
        rec = tg.get(lv.name) if lv.ok else None
        preds = {defname(p) for p in rec["Predicates"]} if rec else set()
        if r.cls in ("apx", "avx10.2", "avx10.3", "post-iced") or \
                names & {"APX_F", "AVX10_VER2"} or \
                preds & (LLVM_APX | LLVM_AVX10_2):
            out.add((r.mode, r.code))
    return out


# Reviewed figures. A change in any count fails the check.
PAIRS = {
    ('apx', 64): 2962,
    ('avx10.2', 16): 258,
    ('avx10.2', 32): 258,
    ('avx10.2', 64): 262,
    ('avx10.3', 16): 171,
    ('avx10.3', 32): 171,
    ('avx10.3', 64): 171,
    ('other', 16): 6,
    ('other', 32): 6,
    ('other', 64): 6,
    ('post-iced', 16): 25,
    ('post-iced', 32): 25,
    ('post-iced', 64): 125,
}
AGREE = {
    ('access', 'llvm'): 6274,
    ('access', 'xed'): 7689,
    ('broadcast', 'llvm'): 808,
    ('broadcast', 'xed'): 1320,
    ('bytes', 'llvm'): 4731,
    ('bytes', 'xed'): 4501,
    ('cpl0', 'xed'): 8006,
    ('cpuid', 'llvm'): 2665,
    ('cpuid', 'xed'): 5569,
    ('decode', 'llvm'): 6638,
    ('decode', 'xed'): 8021,
    ('encoding', 'llvm'): 4741,
    ('encoding', 'xed'): 8021,
    ('group', 'llvm'): 6631,
    ('group', 'xed'): 7630,
    ('l', 'llvm'): 1641,
    ('l', 'xed'): 6016,
    ('lock', 'xed'): 3889,
    ('map', 'llvm'): 6638,
    ('map', 'xed'): 8021,
    ('mask', 'llvm'): 1616,
    ('mask', 'xed'): 2701,
    ('memory_bits', 'llvm'): 3164,
    ('memory_bits', 'xed'): 3856,
    ('modes', 'xed'): 5384,
    ('ndd', 'llvm'): 6638,
    ('ndd', 'xed'): 8017,
    ('nf', 'llvm'): 6638,
    ('nf', 'xed'): 8021,
    ('opcode', 'llvm'): 6637,
    ('opcode', 'xed'): 8021,
    ('operand_size', 'llvm'): 835,
    ('operand_size', 'xed'): 2655,
    ('operands', 'llvm'): 6323,
    ('operands', 'xed'): 7739,
    ('pp', 'llvm'): 6619,
    ('pp', 'xed'): 6016,
    ('rflags', 'llvm'): 6482,
    ('rflags', 'xed'): 7237,
    ('rm_group', 'llvm'): 115,
    ('rounding', 'llvm'): 808,
    ('rounding', 'xed'): 1381,
    ('sae', 'llvm'): 808,
    ('sae', 'xed'): 1381,
    ('w', 'llvm'): 4649,
    ('w', 'xed'): 6327,
    ('xacquire', 'xed'): 3889,
    ('xrelease', 'xed'): 3889,
    ('zeroing', 'llvm'): 1616,
    ('zeroing', 'xed'): 2692,
    ('zu', 'llvm'): 6638,
    ('zu', 'xed'): 8021,
}
NO_REFERENCE = {'montmul2': 6, 'sm2': 6, 'sm3': 6, 'sm4': 6, 'ud0': 3, 'xmodexp': 6, 'xrng2': 6, 'xsha384': 6}
REVIEWED = {
    ('access', 'llvm', 'ccmp-false-source'): 46,
    ('access', 'llvm', 'legacy-inherited'): 45,
    ('access', 'xed', 'ccmp-false-source'): 54,
    ('access', 'xed', 'legacy-inherited'): 188,
    ('access', 'xed', 'prefetch-address-only'): 3,
    ('bytes', 'llvm', 'llvm-drops-operand-size'): 6,
    ('bytes', 'llvm', 'llvm-ppx-without-w'): 4,
    ('bytes', 'llvm', 'llvm-rex2-mandatory-prefix'): 13,
    ('bytes', 'llvm', 'no-zhaoxin-reference'): 6,
    ('bytes', 'llvm', 'rex2-identity'): 1809,
    ('bytes', 'llvm', 'rex2-identity+equivalent:ignored-66'): 18,
    ('bytes', 'llvm', 'rex2-identity+equivalent:ignored-w'): 21,
    ('bytes', 'llvm', 'rex2-identity+equivalent:modrm-rm'): 21,
    ('bytes', 'llvm', 'rex2-identity+legacy-inherited'): 9,
    ('bytes', 'xed', 'equivalent:alias-group'): 192,
    ('bytes', 'xed', 'equivalent:count-one'): 224,
    ('bytes', 'xed', 'equivalent:direction'): 163,
    ('bytes', 'xed', 'equivalent:movzxc'): 8,
    ('bytes', 'xed', 'rex2-identity'): 1787,
    ('bytes', 'xed', 'rex2-identity+equivalent:alias-group'): 25,
    ('bytes', 'xed', 'rex2-identity+equivalent:count-one'): 64,
    ('bytes', 'xed', 'rex2-identity+equivalent:direction'): 48,
    ('bytes', 'xed', 'rex2-identity+equivalent:ignored-w'): 4,
    ('bytes', 'xed', 'rex2-identity+equivalent:implicit-lock'): 4,
    ('bytes', 'xed', 'rex2-identity+equivalent:other-opcode'): 16,
    ('bytes', 'xed', 'rex2-identity+equivalent:prefix-order'): 10,
    ('bytes', 'xed', 'rex2-identity+equivalent:short-form'): 7,
    ('bytes', 'xed', 'rex2-identity+equivalent:x87-alias'): 5,
    ('bytes', 'xed', 'rex2-identity+legacy-inherited'): 1,
    ('bytes', 'xed', 'xed-encoder-drops-zu'): 56,
    ('bytes', 'xed', 'xed-encoder-evex16'): 878,
    ('bytes', 'xed', 'xed-encoder-movzxc'): 8,
    ('bytes', 'xed', 'xed-encoder-other-iclass'): 20,
    ('cpl0', 'xed', 'legacy-inherited'): 15,
    ('cpuid', 'llvm', 'llvm-avx10.2-predicate'): 60,
    ('cpuid', 'xed', 'apx-nci-intel-table'): 530,
    ('cpuid', 'xed', 'legacy-inherited'): 8,
    ('cpuid', 'xed', 'rex2-adds-apx-f'): 1706,
    ('cpuid', 'xed', 'rex2-adds-apx-f+legacy-inherited'): 208,
    ('decode', 'llvm', 'legacy-inherited'): 96,
    ('decode', 'llvm', 'llvm-lacks-nf-zu'): 12,
    ('decode', 'llvm', 'llvm-lacks-sal-alias'): 96,
    ('decode', 'llvm', 'llvm-lacks-test-alias'): 128,
    ('decode', 'llvm', 'llvm-predates-avx10.3'): 990,
    ('decode', 'llvm', 'llvm-predates-extension'): 98,
    ('decode', 'llvm', 'no-zhaoxin-reference'): 36,
    ('decode', 'xed', 'legacy-inherited'): 6,
    ('decode', 'xed', 'no-zhaoxin-reference'): 42,
    ('decode', 'xed', 'xed-lacks-amx-transpose-tf32'): 25,
    ('encoding', 'llvm', 'rex2-identity'): 1897,
    ('group', 'llvm', 'legacy-inherited'): 7,
    ('group', 'xed', 'alias-group'): 256,
    ('group', 'xed', 'legacy-inherited'): 11,
    ('l', 'llvm', 'llvm-comxsh-length'): 12,
    ('memory_bits', 'llvm', 'legacy-inherited'): 4,
    ('memory_bits', 'llvm', 'llvm-movzxc-store-width'): 3,
    ('memory_bits', 'xed', 'legacy-inherited'): 30,
    ('memory_bits', 'xed', 'prefetch-address-only'): 3,
    ('ndd', 'xed', 'push2-pop2-nd'): 4,
    ('opcode', 'llvm', 'legacy-inherited'): 1,
    ('operand_size', 'llvm', 'legacy-inherited'): 14,
    ('operand_size', 'llvm', 'llvm-ppx-without-w'): 2,
    ('operand_size', 'xed', 'legacy-inherited'): 4,
    ('operands', 'llvm', 'legacy-inherited'): 110,
    ('operands', 'llvm', 'llvm-absolute-immediate'): 1,
    ('operands', 'llvm', 'llvm-ppx-without-w'): 2,
    ('operands', 'llvm', 'llvm-rex2-mandatory-prefix'): 10,
    ('operands', 'llvm', 'llvm-shift-one'): 192,
    ('operands', 'xed', 'legacy-inherited'): 282,
    ('pp', 'llvm', 'llvm-rex2-mandatory-prefix'): 13,
    ('pp', 'llvm', 'no-zhaoxin-reference'): 6,
    ('rflags', 'llvm', 'ccmp-constant-condition'): 92,
    ('rflags', 'llvm', 'legacy-inherited'): 60,
    ('rflags', 'llvm', 'llvm-rex2-mandatory-prefix'): 2,
    ('rflags', 'llvm', 'llvm-vmx-flags'): 2,
    ('rflags', 'xed', 'legacy-inherited'): 28,
    ('rflags', 'xed', 'xed-ccmp-condition-read'): 756,
    ('w', 'llvm', 'llvm-ignores-w'): 1,
    ('w', 'llvm', 'llvm-rejects-ignored-w'): 69,
    ('w', 'xed', 'legacy-inherited'): 37,
    ('zeroing', 'xed', 'zeroing-memory-destination'): 9,
}


def report(sel, ledger, args):
    pairs = Counter()
    for (mode, code), cls in {(r.mode, r.code): r.cls for r in sel}.items():
        pairs[(cls, mode)] += 1
    rows = Counter(r.cls for r in sel)
    print("Selected mode and form pairs (rows):")
    for cls in ("apx", "avx10.2", "avx10.3", "post-iced", "other"):
        cells = ", ".join(f"{m}-bit {pairs[(cls, m)]}" for m in (16, 32, 64) if pairs[(cls, m)])
        print(f"  {cls}: {cells} ({rows[cls]} rows)")
    fields = sorted({f for f, _ in ledger.agree} | {f for f, _, _ in ledger.reviewed})
    print("| Field | XED agree | XED reviewed | LLVM agree | LLVM reviewed |")
    print("|---|---:|---:|---:|---:|")
    for f in fields:
        cells = []
        for ref in ("xed", "llvm"):
            a = ledger.agree[(f, ref)]
            d = sum(v for (ff, rr, _), v in ledger.reviewed.items() if ff == f and rr == ref)
            cells += [str(a) if a or d else "-", str(d) if a or d else "-"]
        print(f"| {f} | " + " | ".join(cells) + " |")
    print("Reviewed classes:")
    for key, n in sorted(ledger.reviewed.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2])):
        row, ours, theirs = ledger.examples[key]
        extra = f"\t{row.key}\t{row.raw.hex()}\t{row.text}\t{ours}\t{theirs}" if args.details else ""
        print(f"{n}\t{key[0]}\t{key[1]}\t{key[2]}{extra}")
    if args.rows:
        with open(args.rows, "w", encoding="utf-8") as f:
            for line in ledger.lines:
                f.write("\t".join(map(str, line)) + "\n")
    found = {"pairs": dict(sorted(pairs.items())), "agree": dict(sorted(ledger.agree.items())),
             "reviewed": dict(sorted(ledger.reviewed.items()))}
    failed = False
    for name, expected in (("pairs", PAIRS), ("agree", AGREE), ("reviewed", REVIEWED)):
        for key in sorted(set(expected) | set(found[name]), key=str):
            if expected.get(key, 0) != found[name].get(key, 0):
                print(f"changed {name} {key}: expected {expected.get(key, 0)}, "
                      f"found {found[name].get(key, 0)}")
                failed = True
    referenced = {(r.mode, r.code) for r in sel if r.referenced}
    missing = Counter()
    for mode, code, name in sorted({(r.mode, r.code, r.mnemonic) for r in sel
                                    if (r.mode, r.code) not in referenced}):
        missing[name] += 1
    print("Without a reference on this host (mnemonic: mode and form pairs): " +
          ", ".join(f"{k}: {v}" for k, v in sorted(missing.items())))
    if missing != NO_REFERENCE:
        print(f"changed forms without a reference: expected {NO_REFERENCE}, found {dict(missing)}")
        failed = True
    if failed:
        raise SystemExit("the comparison differs from the reviewed counts")
    print("All counts match the reviewed figures.")


if __name__ == "__main__":
    main()
