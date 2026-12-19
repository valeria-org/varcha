# ---------------------------------------------------------- normalization

VARCHA_MAP = {"Primary": 0, "Map0F": 1, "Map0F38": 2, "Map0F3A": 3, "Map4": 4, "Map5": 5,
              "Map6": 6, "Map7": 7}
LLVM_MAP = {"OB": 0, "TB": 1, "T8": 2, "TA": 3, "T_MAP4": 4, "T_MAP5": 5, "T_MAP6": 6,
            "T_MAP7": 7}
VARCHA_PP = {"Np": 0, "P66": 1, "PF3": 2, "PF2": 3}
LLVM_PP = {"PS": 0, "NoPrfx": 0, "PD": 1, "XS": 2, "XD": 3}
XED_ENCODING = {0: "Legacy", 1: "Vex", 2: "Evex", 3: "Xop"}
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
    tied = re.findall(r"\$(\w+)\s*=\s*\$(\w+)", rec["Constraints"])
    read = set(ins)
    for a, b in tied:
        if a in outs or b in outs:
            read |= {a, b}
    types = {}
    for dag in (rec["OutOperandList"], rec["InOperandList"]):
        for arg, name in dag["args"]:
            types[name] = defname(arg)
    out = []
    for name in re.findall(r"\$\{?(\w+)", intel_variant(rec["AsmString"])):
        t = types.get(name)
        if t is None or name == "mask" or t in ("AVX512RC", "ccode", "cflags"):
            continue
        out.append((name in read, name in outs, llvm_type(t)))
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


# ------------------------------------------------------------- comparison

class Ledger:
    def __init__(self):
        self.agree = Counter()
        self.reviewed = Counter()
        self.open = []
        self.examples = {}
        self.lines = []

    def same(self, field, ref):
        self.agree[(field, ref)] += 1

    def differ(self, row, field, ref, ours, theirs, reason):
        key = (field, ref, reason or "OPEN")
        self.reviewed[key] += 1
        self.examples.setdefault(key, (row, ours, theirs))
        self.lines.append((row.key, field, ref, reason or "OPEN", row.raw.hex(), row.text,
                           str(ours), str(theirs)))
        if not reason:
            self.open.append(key)


def classify_bytes(row, ref, theirs, other):
    """Reason for a reference encoding that differs from Varcha's bytes.
    `other` is the reference's decoding of its own bytes."""
    raw, mode = row.raw, row.mode
    reasons = []
    ours = raw
    if row.encoding == "Rex2":
        ours = rex2_legacy(raw, mode)
        reasons.append("rex2-identity")
        if ours == theirs:
            return "+".join(reasons)
    a, b = layout(ours, mode), layout(theirs, mode)
    if ours[:a.opcode_at] == theirs[:b.opcode_at] or row.encoding == "Rex2":
        op_a, op_b = ours[a.opcode_at], theirs[b.opcode_at]
        rest_a, rest_b = ours[a.opcode_at + 1:], theirs[b.opcode_at + 1:]
        if op_a ^ op_b == 2 and op_a & 0xC4 == 0 and len(rest_a) == len(rest_b):
            reasons.append("direction")
            return "+".join(reasons)
        if op_a in (0xC0, 0xC1) and op_b in (0xD0, 0xD1) and rest_a[-1:] == b"\x01":
            reasons.append("count-one")
            if (rest_a[0] ^ rest_b[0]) & 0x38:
                reasons.append("sal-shl")
            return "+".join(reasons)
        if op_a == op_b and op_a in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and \
                (rest_a[0] ^ rest_b[0]) == 0x10 and rest_a[1:] == rest_b[1:]:
            reasons.append("sal-shl")
            return "+".join(reasons)
    if other is not None and other.ok:
        if row.xed and row.xed.ok and other.iform.endswith("_AVX512") and \
                row.xed.iform.endswith("_MOVZXC"):
            return "xed-encoder-movzxc"
        if row.xed and row.xed.ok and row.xed.iform.endswith("_ZU") and \
                not other.iform.endswith("_ZU"):
            return "xed-encoder-drops-zu"
    return None


def xed_w(row, x, probe):
    """W0, W1 or Ignored from XED: the bit is ignored if flipping it gives
    the same IFORM and operand widths."""
    cur = "W1" if x.f("REXW") else "W0"
    if probe is None or not probe.ok:
        return cur
    same = probe.iform == x.iform and [(o.name, o.bits) for o in probe.explicit()] == \
        [(o.name, o.bits) for o in x.explicit()]
    return "Ignored" if same else cur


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


def compare(row, ledger, tg, xed_probe, llvm_probe, xed32, alt):
    """Compare one Varcha row with both references."""
    x, lv = row.xed, row.llvm
    rec = tg.get(lv.name) if lv and lv.ok else None
    full_x = x.ok and x.length == len(row.raw)
    evex = row.encoding == "Evex"
    apx_evex = evex and row.cls == "apx"
    mem = row.shape == "mem"

    # Decoding at all.
    for ref, ok in (("xed", full_x), ("llvm", rec is not None)):
        if ok:
            ledger.same("decode", ref)
        else:
            ledger.differ(row, "decode", ref, row.text, "-", reason_decode(row, ref, alt))

    # Encoding: each reference re-encodes the instruction it decoded.
    if full_x:
        if x.encoded == row.raw.hex():
            ledger.same("bytes", "xed")
        elif x.encoded.startswith("!"):
            ledger.differ(row, "bytes", "xed", row.raw.hex(), x.encoded,
                          "xed-encoder-evex16" if row.mode == 16 and evex else
                          "xed-encoder-movzxc" if x.iform.endswith("_MOVZXC") else None)
        else:
            theirs = bytes.fromhex(x.encoded)
            ledger.differ(row, "bytes", "xed", row.raw.hex(), x.encoded,
                          classify_bytes(row, "xed", theirs, alt.get(("xed", row.mode, x.encoded))))
    if rec is not None:
        if lv.encoded == row.raw:
            ledger.same("bytes", "llvm")
        else:
            ledger.differ(row, "bytes", "llvm", row.raw.hex(), lv.encoded.hex(),
                          classify_bytes(row, "llvm", lv.encoded, None))

    # Encoding fields.
    def field(name, ours, ref, theirs, reason=None):
        if ours == theirs:
            ledger.same(name, ref)
        else:
            ledger.differ(row, name, ref, ours, theirs, reason)

    if full_x:
        enc = "Rex2" if x.f("REX2") else XED_ENCODING[x.f("VEXVALID")]
        field("encoding", row.encoding, "xed", enc)
        field("map", VARCHA_MAP[row.map], "xed", x.f("MAP"))
        if row.encoding in ("Vex", "Evex"):
            pp = x.f("VEX_PREFIX")
            ours = VARCHA_PP.get(row.prefix)
            if ours is None:   # operand-size forms: pp is 0, or 66 for o16
                ours = 1 if row.operand_size == "16" else 0
            field("pp", ours, "xed", pp)
        embedded = any(k.endswith(", Opcode)") for k in row.operands)
        field("opcode", row.opcode, "xed", x.f("NOMINAL_OPCODE") & (0xF8 if embedded else 0xFF))
        if row.operand_size != "-":
            field("operand_size", int(row.operand_size), "xed", {1: 16, 2: 32, 3: 64}[x.f("EOSZ")])
        if row.encoding != "Legacy":
            p = xed_probe.get("w")
            if row.w != "-":
                field("w", row.w, "xed", xed_w(row, x, p))
            elif x.f("REXW"):
                field("w", "-", "xed", "W1")
        if row.encoding in ("Vex", "Evex") and not apx_evex:
            field("l", row.l, "xed", xed_l(x))
        elif apx_evex:
            field("l", row.l, "xed", "L128" if x.f("VL") == 0 else "?")
    if rec is not None:
        enc = LLVM_ENCODING[defname(rec["OpEnc"])]
        if defname(rec["explicitOpPrefix"]) == "ExplicitREX2":
            enc = "Rex2"
        field("encoding", row.encoding, "llvm", enc,
              "rex2-identity" if row.encoding == "Rex2" and enc == "Legacy" else None)
        field("map", VARCHA_MAP[row.map], "llvm", LLVM_MAP.get(defname(rec["OpMap"]), "?"))
        if row.encoding in ("Vex", "Evex"):
            ours = VARCHA_PP.get(row.prefix)
            if ours is None:
                ours = 1 if row.operand_size == "16" else 0
            field("pp", ours, "llvm", LLVM_PP.get(defname(rec["OpPrefix"]), "?"))
        opcode = bits_value(rec["Opcode"])
        field("opcode", row.opcode, "llvm", opcode)
        form = defname(rec["Form"])
        m = re.fullmatch(r"MRM(\d)[rmX]", form)
        field("group", row.group, "llvm", m.group(1) if m else "-")
        if row.encoding in ("Vex", "Evex"):
            if row.w != "-":
                field("w", row.w, "llvm", llvm_w(rec))
            if not apx_evex:
                field("l", row.l, "llvm", llvm_l(rec))

    # ModRM.reg as an opcode extension: XED must change the operation when
    # it changes, unless Varcha calls it an operand or ignored.
    p = xed_probe.get("reg")
    if full_x and p is not None:
        selects = not p.ok or p.iclass != x.iclass or p.iform != x.iform
        field("group", row.group != "-", "xed", selects)

    # Operand kinds.
    ours = [varcha_kind(k) for k in row.operands]
    if full_x:
        theirs = xed_kinds(x)
        ok = len(ours) == len(theirs) and all(
            kinds_match(a, b, row.shape) for a, b in zip(ours, theirs))
        field("operands", True, "xed", ok)
        if not ok:
            ledger.lines[-1] = ledger.lines[-1][:6] + (str(ours), str(theirs))
    if rec is not None:
        theirs = llvm_operands(rec)
        ok = len(ours) == len(theirs) and all(
            kinds_match((a[0], a[1]) if a[0] == "r" else a, b, row.shape) or
            (a[0] == "rm" and b[0] in ("r", "m")) or
            (a[0] in ("imm", "rel") and b[0] == a[0]) or (a[0] == "fixed" and b == ("r", a[1]))
            for a, b in zip(ours, theirs))
        field("operands", True, "llvm", ok)
        if not ok:
            ledger.lines[-1] = ledger.lines[-1][:6] + (str(ours), str(theirs))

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
        decorators(row, ledger, field, x if full_x else None, rec, xed_probe, llvm_probe, tg)

    # Prefix properties of the memory form and privilege, from XED attributes.
    if full_x:
        if mem:
            field("lock", "lock" in row.flags, "xed", "LOCKABLE" in x.attributes)
            field("xacquire", "xacquire" in row.flags, "xed", "HLE_ACQ_ABLE" in x.attributes)
            field("xrelease", "xrelease" in row.flags, "xed", "HLE_REL_ABLE" in x.attributes)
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
        if ours == theirs:
            ledger.same("cpuid", "xed")
        else:
            ledger.differ(row, "cpuid", "xed", row.cpuid, x.cpuid, reason_cpuid(row, x, ours, theirs))
    if rec is not None:
        preds = {defname(p) for p in rec["Predicates"]}
        apx = all(APX_F in g for g in ours) and bool(ours)
        v2 = bool(ours) and all(any(t[0] == 0x24 and t[3] == 0xFF and t[4] == 2 for t in g)
                                for g in ours if not any(t[:2] == (0x24, 1) for t in g))
        if preds & LLVM_APX:
            field("cpuid", True, "llvm", apx)
        if preds & LLVM_AVX10_2:
            field("cpuid", True, "llvm", v2)

    # Valid modes: 64-bit-only forms mean something else to XED in 32-bit code.
    if row.mode == 64 and row.modes == 4 and full_x:
        y = xed32.get(row.raw.hex())
        same = y is not None and y.ok and y.length == len(row.raw) and y.iform == x.iform
        field("modes", False, "xed", same)

    # Operand access.
    if full_x:
        access(row, ledger, field, x, rec)
    elif rec is not None:
        access(row, ledger, field, None, rec)


def decorators(row, ledger, field, x, rec, xed_probe, llvm_probe, tg):
    mem = row.shape == "mem"
    probe = lambda key: (xed_probe.get(key), llvm_probe.get(key))
    xk, lk = probe("k")
    xkz, lkz = probe("kz")
    xb, lb = probe("b")
    lrec = lambda l: tg.get(l.name) if l is not None and l.ok else None
    if x is not None:
        same = lambda p: p is not None and p.ok and p.iclass == x.iclass
        if "mask-required" not in row.flags:
            field("mask", "mask" in row.flags, "xed", same(xk) if xk is not None else
                  x.f("MASK") != 0 or "MASKOP_EVEX" in x.attributes)
        field("zeroing", "zeroing" in row.flags, "xed", same(xkz) and xkz.f("ZEROING") == 1)
        if mem:
            field("broadcast", row.broadcast_bits, "xed",
                  xb.memory_bytes * 8 if same(xb) and xb.f("BCAST") else 0)
        elif xb is not None:
            field("rounding", "rounding" in row.flags, "xed", same(xb) and xb.f("ROUNDC") != 0)
            field("sae", "sae" in row.flags, "xed",
                  same(xb) and xb.f("SAE") == 1 and xb.f("ROUNDC") == 0)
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
            field("rounding", "rounding" in row.flags, "llvm", bool(rb and rb["hasEVEX_RC"]))
            field("sae", "sae" in row.flags, "llvm",
                  bool(rb and rb["hasEVEX_B"] and not rb["hasEVEX_RC"]))


XED_ACTION = {"R": (1, 0), "W": (0, 1), "RW": (1, 1), "CR": (1, 0), "CW": (0, 1), "RCW": (1, 1),
              "CRW": (1, 1)}


def access(row, ledger, field, x, rec):
    n = len(row.operands)
    ours = [(row.reads >> k & 1, row.writes >> k & 1) for k in range(n)]
    if x is not None:
        shown = [o for o in x.operands if o.visibility != "SUPPRESSED" and o.nonterminal != "MASK1"]
        if len(shown) == n:
            theirs = [XED_ACTION.get(o.action, (9, 9)) for o in shown]
            field("access", tuple(ours), "xed", tuple(theirs))
    if rec is not None:
        acc = llvm_access(rec)
        if len(acc) == n:
            theirs = []
            for k, (r, w, kind) in enumerate(acc):
                if kind == ("m",):       # LLVM lists memory among the inputs
                    theirs.append(ours[k])
                else:
                    theirs.append((int(r), int(w)))
            field("access", tuple(ours), "llvm", tuple(theirs))


def reason_decode(row, ref, alt):
    return None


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


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--varcha", required=True, help="the built opinfo_refs example")
    ap.add_argument("--xed", required=True, help="the built tools/xed_opinfo.c adapter")
    ap.add_argument("--llvm-mc", default="llvm-mc-21")
    ap.add_argument("--tablegen", required=True, help="llvm-tblgen -dump-json output for X86.td")
    ap.add_argument("--details", action="store_true", help="print every difference")
    ap.add_argument("--rows", help="write one TSV line per difference")
    args = ap.parse_args()

    dump = subprocess.run([args.varcha], capture_output=True, text=True, check=True).stdout
    rows = load_varcha_text(dump)
    # First pass: what each reference makes of every row.
    xed = run_xed(args.xed, sorted({(r.mode, r.raw.hex()) for r in rows}))
    llvm = {m: run_llvm(args.llvm_mc, m, sorted({r.raw.hex() for r in rows if r.mode == m}))
            for m in (16, 32, 64)}
    with open(args.tablegen, encoding="utf-8") as f:
        tg = json.load(f)
    for r in rows:
        r.xed = xed[(r.mode, r.raw.hex())]
        r.llvm = llvm[r.mode][r.raw.hex()]
    selected = select(rows, tg)
    sel = [r for r in rows if (r.mode, r.code) in selected]

    # Second pass: single-field variants and what the references emitted.
    for r in sel:
        r.probes = probes(r)
    xin = {(r.mode, p.hex()) for r in sel for p in r.probes.values()}
    xin |= {(32, r.raw.hex()) for r in sel if r.mode == 64}
    xin |= {(r.mode, r.xed.encoded) for r in sel if r.xed.ok and r.xed.encoded and
            not r.xed.encoded.startswith("!")}
    xed2 = run_xed(args.xed, sorted(xin))
    llvm2 = {m: run_llvm(args.llvm_mc, m, sorted({p.hex() for r in sel if r.mode == m
                                                 for p in r.probes.values()} |
                                                {rex2_legacy(r.raw, m).hex() for r in sel
                                                 if r.mode == m and r.encoding == "Rex2"}))
             for m in (16, 32, 64)}
    vin = {(r.mode, r.xed.encoded) for r in sel if r.xed.ok and r.xed.encoded and
           not r.xed.encoded.startswith("!") and r.xed.encoded != r.raw.hex()}
    vin |= {(r.mode, r.llvm.encoded.hex()) for r in sel if r.llvm.ok and r.llvm.encoded != r.raw}
    varcha_alt = run_varcha(args.varcha, sorted(vin))
    alt = {("xed", m, h): xed2.get((m, h)) for m, h in xin}
    alt.update({("llvm-legacy", m, h): v for m in llvm2 for h, v in llvm2[m].items()})
    alt.update({("varcha", m, h): v for (m, h), v in varcha_alt.items()})

    ledger = Ledger()
    xed32 = {h: v for (m, h), v in xed2.items() if m == 32}
    for r in sel:
        xp = {k: xed2[(r.mode, p.hex())] for k, p in r.probes.items()}
        lp = {k: llvm2[r.mode][p.hex()] for k, p in r.probes.items()}
        compare(r, ledger, tg, xp, lp, xed32, alt)
    report(rows, sel, ledger, args)


def load_varcha_text(text):
    import io
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False, encoding="utf-8") as f:
        f.write(text)
    return load_varcha(f.name)


def select(rows, tg):
    """Form IDs of APX or AVX10.2 in the view of Varcha or either reference."""
    out = set()
    for r in rows:
        x, lv = r.xed, r.llvm
        names = {t[0] for g in x.cpuid for t in g} if x.ok else set()
        rec = tg.get(lv.name) if lv.ok else None
        preds = {defname(p) for p in rec["Predicates"]} if rec else set()
        if r.cls in ("apx", "avx10.2") or names & {"APX_F", "AVX10_VER2"} or \
                preds & (LLVM_APX | LLVM_AVX10_2):
            out.add((r.mode, r.code))
    return out


def report(rows, sel, ledger, args):
    forms = {(r.mode, r.code) for r in sel}
    print(f"Selected {len(forms)} mode and form pairs ({len(sel)} rows): "
          f"{Counter(r.cls for r in sel)}")
    fields = sorted({f for f, _ in ledger.agree} | {f for f, _, _ in ledger.reviewed})
    print("| Field | Reference | Agree | Differ |")
    for f in fields:
        for ref in ("xed", "llvm"):
            a = ledger.agree[(f, ref)]
            d = sum(v for (ff, rr, _), v in ledger.reviewed.items() if ff == f and rr == ref)
            if a or d:
                print(f"| {f} | {ref} | {a} | {d} |")
    print()
    for key, n in sorted(ledger.reviewed.items()):
        row, ours, theirs = ledger.examples[key]
        print(n, *key, row.key, row.raw.hex(), row.text, "|", ours, "|", theirs, sep="\t")
    if args.rows:
        with open(args.rows, "w", encoding="utf-8") as f:
            for line in ledger.lines:
                f.write("\t".join(map(str, line)) + "\n")


if __name__ == "__main__":
    main()
