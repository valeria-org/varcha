def xed_w(row, x, probe):
    """W0, W1 or Ignored from XED: the bit is ignored if flipping it gives
    the same IFORM and operand widths."""
    cur = "W1" if x.f("REXW") else "W0"
    if probe is None or not probe.ok:
        return cur
    shape = lambda d: (d.iform, [(o.name, o.bits, o.reg) for o in d.operands
                                 if o.visibility != "SUPPRESSED"])
    same = shape(probe) == shape(x)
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
            pp = XED_PP[x.f("VEX_PREFIX")]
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
        if defname(rec["Form"]).endswith("CC"):   # condition in the opcode's low nibble
            field("opcode", row.opcode & 0xF0, "llvm", opcode)
        else:
            field("opcode", row.opcode, "llvm", opcode)
        form = defname(rec["Form"])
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
            lp = xed_probe.get("lock")
            locked = lp is not None and lp.ok and lp.iclass.startswith(x.iclass) and \
                lp.length == len(row.raw) + 1
            attrs = x.attributes | (lp.attributes if locked else frozenset())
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
            own = bool(rb) and (llvm_l(rb) == llvm_l(rec) or rec["ignoresVEX_L"])
            field("rounding", "rounding" in row.flags, "llvm", own and bool(rb["hasEVEX_RC"]))
            field("sae", "sae" in row.flags, "llvm",
                  own and bool(rb["hasEVEX_B"]) and not rb["hasEVEX_RC"])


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
