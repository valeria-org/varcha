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
    if theirs[:1] == b"\xf0" and theirs[1:] == ours:
        return "implicit-lock"
    a, b = opcode_byte(ours, mode), opcode_byte(theirs, mode)
    oa, ob = ours[a], theirs[b]
    ma = ours[a + 1] if a + 1 < len(ours) else None
    mb = theirs[b + 1] if b + 1 < len(theirs) else None
    pa, pb = ours[:a], theirs[:b]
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
    if len(theirs) < len(ours) and ob & 0xF8 in (0x50, 0x58, 0x90):
        return "short-form"
    if oa in (0xDC, 0xDD, 0xDE, 0xDF) and ob in (0xD8, 0xD9, 0xDD):
        return "x87-alias"
    if oa == ob and ours[a:] == theirs[b:]:
        sa, sb = sorted(pa), sorted(pb)
        if sa == sb:
            return "prefix-order"
        if [p for p in pa if p != 0x66] == list(pb):
            return "ignored-66"
        if pb == bytes([0x48]) + pa or pb == pa + bytes([0x48]):
            return "redundant-rex-w"
        if len(pa) == len(pb) and pa[-1] ^ pb[-1] == 8:
            return "ignored-w"
        return "prefixes"
    return "other-opcode"


def bytes_obs(row, ref, theirs, ctx):
    """Reason for a reference encoding E that differs from Varcha's bytes."""
    mode, ours = row.mode, row.raw
    prefix = []
    if row.encoding == "Rex2":
        ours = rex2_legacy(row.raw, mode)
        prefix.append("rex2-identity")
        if theirs == ours:
            return "rex2-identity"
    tag = lambda name: "+".join(prefix + [name])
    x, y = row.xed, ctx.xed_alt.get((mode, theirs.hex()))
    v = ctx.varcha_alt.get((mode, theirs.hex()))
    if x.ok and y is not None and y.ok and x.iform.endswith("_ZU") and \
            not y.iform.endswith("_ZU"):
        return f"{ref}-encoder-drops-zu"
    equivalent = x.ok and y is not None and y.ok and y.length == len(theirs) and \
        y.iclass == x.iclass and shape_of(y) == shape_of(x) and v is not None and \
        v[0] == "ok" and v[4] == "true"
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
            field("bytes", row.raw.hex(), "llvm", shown, bytes_obs(row, "llvm", filled, ctx))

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
        if row.encoding != "Legacy":
            if row.w != "-":
                field("w", row.w, "xed", xed_w(row, x, xp.get("w")))
            elif x.f("REXW"):
                field("w", "-", "xed", "W1")
        if row.encoding in ("Vex", "Evex") and not apx_evex:
            field("l", row.l, "xed", xed_l(x))
        elif apx_evex:
            field("l", row.l, "xed", "L128" if x.f("VL") == 0 else "?")
        p = xp.get("reg")
        if p is not None:
            selects = not p.ok or p.iclass != x.iclass or p.iform != x.iform
            field("group", row.group != "-", "xed", selects)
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
                field("w", row.w, "llvm", llvm_w(rec))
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
        ok = len(ours) == len(theirs) and all(
            kinds_match((a[0], a[1]) if a[0] == "r" else a, b, row.shape) or
            (a[0] == "rm" and b[0] in ("r", "m")) or
            (a[0] in ("imm", "rel") and b[0] == a[0]) or (a[0] == "fixed" and b == ("r", a[1]))
            for a, b in zip(ours, theirs))
        field("operands", ours, "llvm", ours if ok else theirs)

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
        decorators(row, field, x if full_x else None, rec, xp, lp, ctx.tg)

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
            theirs = tuple(ours[k] if kind == ("m",) else (int(r), int(w))
                           for k, (r, w, kind) in enumerate(acc))
            field("access", ours, "llvm", theirs)
    return out


def fmt_cpuid(groups):
    return "|".join(sorted(",".join(f"{l:x}.{s:x}.{r}.{m:x}={v:x}" for l, s, r, m, v in sorted(g))
                           for g in groups)) or "-"


def decorators(row, field, x, rec, xp, lp, tg):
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
            own = bool(rb) and (llvm_l(rb) == llvm_l(rec) or bool(rec["ignoresVEX_L"]))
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


def classify(row, obs, twin_obs):
    """The reviewed reason of one difference, or None."""
    if obs.reason:
        return obs.reason
    if twin_obs is not None and (obs.ours, obs.theirs) == twin_obs:
        return "legacy-inherited"
    return RULES.get((obs.field, obs.ref), lambda r, o: None)(row, obs)


RULES = {}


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
    ap.add_argument("--details", action="store_true", help="print every difference")
    ap.add_argument("--rows", help="write one TSV line per difference")
    args = ap.parse_args()

    dump = subprocess.run([args.varcha], capture_output=True, text=True, check=True).stdout
    rows = load_varcha_text(dump)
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
    selected = select(rows, tg)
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
            twin_obs[(t.key, o.field, o.ref)] = (o.ours, o.theirs)
    for r in sel:
        t = twins.get(r.key)
        for o in compare(r, ctx):
            prior = twin_obs.get((t.key, o.field, o.ref)) if t is not None else None
            reason = None if o.ours == o.theirs and not o.reason else classify(r, o, prior)
            ledger.add(r, o, reason)
    report(rows, sel, ledger, args)


def load_varcha_text(text):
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
