"""Static, installed-package comparison to every active XED decoder form.

See backends/x86/XED-INVENTORY.md. XED's metadata defines the denominator
before any witness bytes are read. Only XED identifies a sample's table slot.
This program never assembles instructions from definitions or runs samples.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import csv
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
from itertools import chain
from pathlib import Path
import re
import subprocess
import sys

import varcha as v

# Allow -I with an installed wheel. Reuse the pinned fixture readers only.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_apx_census as apx
import check_apx_layout
import check_avx_census as avx
import check_xed_more as more

sys.path.pop(0)
MODES = (16, 32, 64)
IP = 0x1000
DB_SHA = "69fdb08952843641ed211f672b7fc00bbe900ed9ea6bee55aa55b88d6c102971"
SLOTS_SHA = "061036978f8774d1601efb0a58c70af1854ccb1e74cc23e87e02a6387a48646b"
POOL_SHA = "6ce371fb4cf87c95a67bba6b9c0c17bc41ff2e9a407648721b30194230a942c4"
ICED_SHA = "dd093db454b8ee05788864004cb300fc25d574f4bd8784bb4f6e7433ad5f16e8"
GAS_SHA = "e18939cd6aea9d67c7a1a64ac84aaeaed91bb32bc54afb1446b65cbddf6ff060"
RESULT_SHA = "c402d4cab2f7edf6b85e2afa8d0110e9e05d632fdf7f062c726ef4b16cfc85f9"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def xed(args, option, samples=()):
    command = [str(args.oracle.resolve())]
    if option != "any":
        command.append(option)
    return subprocess.run(command, input="".join(h + "\n" for h in samples),
                          check=True, text=True, stdout=subprocess.PIPE).stdout


def excluded(r, mode):
    """Reason the effective XED pattern cannot appear in this machine mode."""
    m = r.mode_restriction
    if (isinstance(m, int) and mode != MODES[m]) or (m == "not64" and mode == 64):
        return "MODE"
    require(m in (0, 1, 2, "not64", "unspecified"), m)
    words = set(r.pattern.split())
    if mode != 64 and r.space == "legacy" and words & {"REXW=1", "REXB=1", "REXB4=1", "REX2=1"}:
        return "legacy REX/REX2"
    if (mode == 64 and r.easz == "a16") or (mode != 64 and r.easz == "a64"):
        return "effective address size"
    if mode == 64 and "MODEP5=1" in words:
        return "Pentium has no long mode"
    return ""


def inventory(args):
    # Read the upstream build's effective decoder database. This includes
    # XED's own version and replacement logic, unlike raw source-block counts.
    # XED's fallback mbuild search uses cwd. Resolve the documented
    # sibling checkout directly for isolated installs and out-of-tree runs.
    tree = args.xed_tree.resolve(strict=True)
    original = sys.path.copy()
    try:
        sys.path[:0] = [str(tree / "pysrc"), str(tree.parent / "mbuild")]
        import read_xed_db
    finally:
        sys.path[:] = original
    obj = args.xed_tree / "obj"
    names = ("state", "dec-instructions", "widths", "extra-widths",
             "element-types", "cpuid", "map-descriptions")
    records = read_xed_db.xed_reader_t(
        *(str(obj / "dgen" / f"all-{name}.txt") for name in names)).recs
    fields = "iform iclass isa_set extension category space mode_restriction easz eosz pattern operands"
    lines = ["\t".join(str(getattr(r, field, "")) for field in fields.split()) for r in records]
    require(len(records) == 11243 and sha256("\n".join(sorted(lines)).encode()).hexdigest() == DB_SHA,
            "wrong XED version or build options, see XED-INVENTORY.md")
    forms = defaultdict(list)
    for r in records:
        # Four 0F1C ranges each occupy seven table slots. This is the only
        # cardinality difference in the pinned source. Keep declaration order
        # within each IFORM and check against the compiled library below.
        repeat = 7 if "REG[1-7]" in r.pattern else 1
        require(repeat == 1 or r.iform == "NOP_MEMv_GPRv_0F1C", r.pattern)
        forms[r.iform].extend([r] * repeat)
    text = xed(args, "--table")
    require(sha256(text.encode()).hexdigest() == SLOTS_SHA, "XED decoder table fingerprint")
    index = Counter()
    table = {}
    for line in text.splitlines():
        number, name, iclass = line.split("\t")
        r = forms[name][index[name]]
        index[name] += 1
        require(iclass == r.iclass, line)
        table[int(number)] = r
    require(len(forms) == 9248 and len(table) == 11267 and
            {f: len(rows) for f, rows in forms.items()} == index, "XED table join")
    assigned = {(mode, n) for n, r in table.items() for mode in MODES if not excluded(r, mode)}
    named = {(mode, table[n].iform) for mode, n in assigned}
    require(Counter(m for m, n in assigned) == {16: 8053, 32: 8053, 64: 10836}
            and Counter(m for m, f in named) == {16: 7575, 32: 7575, 64: 9127}, "XED mode counts")
    return table, assigned, named


def examples(args):
    iced = args.iced
    files = {}
    for category, stems in (
        ("Decoder", ("DecoderTest", "DecoderTestMisc", "MemoryTest")),
        ("InstructionInfo", ("InstructionInfoTest_",)),
        ("Formatter", ("InstructionInfos",)),
    ):
        for stem in stems:
            for m in MODES:
                for suffix in (("", "_Misc") if category == "Formatter" else ("",)):
                    f = iced / category / f"{stem}{m}{suffix}.txt"
                    files[f.name] = f.read_bytes()
    for name, text in more.pinned(files, 18, ICED_SHA).items():
        for n, s in enumerate(text.splitlines(), 1):
            if not s.strip() or s.startswith("#"):
                continue
            fields = s.split(",")
            if fields[1].strip() == "INVALID":
                continue
            data = bytes.fromhex(fields[0].strip())
            source = f"{name}:{n}"
            if option := re.search(r"\bdecopt=([^\s]+)", s):
                source += ":" + option[1]
            if 1 <= len(data) <= 15:
                yield data, source
            if enc := re.search(r"\benc=([0-9a-fA-F]+)", s):
                yield bytes.fromhex(enc[1]), source + ":enc"
    for n, (data, _) in enumerate(apx.records(apx.members(args.xed)), 1):
        yield data, f"XED-APX-29:{n}"
    for hx in apx.EXTRA:
        yield bytes.fromhex(hx), f"apx-extra/{hx}"
    for example in more.xed_examples(more.load_xed(args.xed)[1]):
        yield example.data[:example.length], example.source
    for example in more.llvm_examples(args.llvm):
        yield example.data, example.source
    for source, _, data, _ in avx.examples(args):
        yield data, source


# Literal, reviewed additions. XED decodes each one independently. Some
# exercises are redundant at IFORM granularity but reach distinct slots.
EXAMPLES = {
    "rex2-implicit": "d51058 d51050 d51090",
    "0f1c-nop": """0f1c00 0f1c08 0f1c10 0f1c18 0f1c20 0f1c28 0f1c30 0f1c38
                  660f1c00 660f1c08 660f1c10 660f1c18 660f1c20 660f1c28 660f1c30 660f1c38
                  f20f1c00 f20f1c08 f20f1c10 f20f1c18 f20f1c20 f20f1c28 f20f1c30 f20f1c38
                  f30f1c00 f30f1c08 f30f1c10 f30f1c18 f30f1c20 f30f1c28 f30f1c30 f30f1c38""",
    "0f1e-nop": """0f1ec0 660f1ec0 f20f1ec0 f30f1ec0 f30f1ec8 f30f1ed0 f30f1ed8
                  f30f1ee0 f30f1ee8 f30f1ef0 f30f1ef8 f30f1ef9 f30f1efa f30f1efb
                  f30f1efc f30f1efd f30f1efe f30f1eff""",
    "rex-w": "f3486d f2486d f3486f f2486f 489c 489d",
    "mpx-disp": "0f1a4800 0f1a8800000000 0f1b4800 0f1b8800000000",
    "pentium-loops": "e000 e100 f2e000 f3e000 f2e100 f3e100",
    "0f18-nop": "0f18c0 0f18d0 0f18d8 0f18e0 0f18e8 0f18f0 0f18f8 0f1828",
    "w1": "66480f3a630800 c4e3f963c100",
    "llvm21-msr": """f20f38f8c1 f30f38f8c8 c4e77bf6c002000000 c4e77af6c002000000
                     c4e77bf8c002000000 c4e77af8c002000000""",
    "llvm21-amx": """c4e560fdca c4e563fdca c4e562fdca c4e561fdca
                     c4e27b4a0c0b c4e2794a0c0b""",
    "llvm21-movrs": """62f57f086f0b 62f5ff086f0b 62f57e086f0b 62f5fe086f0b
                       62f57f286f0b 62f5ff286f0b 62f57e286f0b 62f5fe286f0b""",
    "x86-vpinterleavel": """62f66d0860cb 62f66d08600b 62f66d2860cb 62f66d28600b
                           62f66d4860cb 62f66d48600b 62f66d0861cb 62f66d08610b
                           62f66d2861cb 62f66d28610b 62f66d4861cb 62f66d48610b""",
    "x86-vbmac": "62f66c48800b 62f6ec48800b",
    "address-32": "67f30fa6c0",
}


def extras(args):
    for group, samples in EXAMPLES.items():
        for h in samples.split():
            yield bytes.fromhex(h), f'supplement/{group}'
    names = ("amx-avx512", "ace_v2", "ace_op_fp")
    files = {f"x86-64-{name}-intel.d": (args.binutils / f"x86-64-{name}-intel.d").read_bytes()
             for name in names}
    for filename, text in more.pinned(files, 3, GAS_SHA).items():
        for n, s in enumerate(text.splitlines(), 1):
            m = re.search(r'(?<![0-9A-Fa-f])(62(?: [0-9a-f]{2}){5,14})(?:\[|\\s)', s)
            if m:
                yield bytes.fromhex(m[1]), f"{filename}:{n}"


@lru_cache(maxsize=3)
def defaults(m):
    p = replace(v.Profile.default(v.Target.X86), mode=m)
    lo = v.profile_extensions(v.Target.X86)
    hi = v.profile_extensions_hi(v.Target.X86)
    flags = v.profile_options(v.Target.X86)
    return p, lo, hi, flags


def profile(m, name, chip):
    p, lo, hi, flags = defaults(m)
    if chip == "PENTIUM":
        return replace(p, extensions_hi=p.extensions_hi | hi["p5-rep"]), "+p5-rep"
    if name == "UD0":
        return replace(p, extensions=p.extensions | lo["short-ud0"]), "+short-ud0"
    if name.startswith("BND"):
        return replace(p, extensions_hi=p.extensions_hi | hi["mpx"]), "+mpx"
    if name.startswith("NOP_") and name != "NOP_90" and not name.endswith("_0F1F"):
        return replace(p, extensions_hi=p.extensions_hi | hi["force-reserved-nop"]), "+force-reserved-nop"
    if name == "VMMCALL":
        return replace(p, extensions_hi=p.extensions_hi & ~hi["sev-es"]), "-sev-es"
    if chip == "any":
        for prefix, feature in [("BSF_", "bmi1"), ("BSR_", "lzcnt")]:
            if name.startswith(prefix):
                return replace(p, options=p.options & ~flags[feature]), "-" + feature
        for f, feature in [("NOP_90", "no-pause"), ("WBINVD", "no-wbnoinvd")]:
            if name == f:
                return replace(p, extensions_hi=p.extensions_hi | hi[feature]), "+" + feature
    return p, "default"


# Match the independent XED ICLASS, including mandatory prefix semantics
# that Varcha stores separately from its bare mnemonic.
CC = {"nb": "ae", "nbe": "a", "nl": "ge", "nle": "g", "z": "e", "nz": "ne"}
SPELLINGS = {
    "fdisi8087_nop": "fndisi", "feni8087_nop": "fneni", "fsetpm287_nop": "fnsetpm",
    "fwait": "wait", "xlat": "xlatb", "popfd": "popf", "popfq": "popf",
    "pushfd": "pushf", "pushfq": "pushf", "sysret64": "sysretq", "ret_far": "retf",
    "prefetch_reserved": "prefetch", "prefetch_exclusive": "prefetch", "ret_near": "ret",
    "call_near": "call", "call_far": "call", "jmp_far": "jmp", "mov_cr": "mov",
    "mov_dr": "mov", "movsd_xmm": "movsd", "cmpsd_xmm": "cmpsd", "bextr_xop": "bextr",
    "syscall_amd": "syscall", "sysret_amd": "sysret", "pextrw_sse4": "pextrw",
    "vpextrw_c5": "vpextrw", "pcmpistri64": "pcmpistri", "vpcmpistri64": "vpcmpistri",
}
VECTOR = re.compile(r"\b(?:[xyz]mm\d+|tmm\d+|mm\d+|bnd\d+|k[0-7])\b")
GPR = re.compile(r"\b(?:[re]?(?:[abcd]x|[sb]p|[ds]i|ip)|[abcd][hl]|[sb]pl|[sd]il|r(?:[89]|[12]\d|3[01])[bwd]?)\b")
REGISTER = re.compile(VECTOR.pattern + "|" + GPR.pattern)


def physical(reg):
    # Only for a known width difference. Keep the low register identity.
    if re.fullmatch(r"[re](?:[abcd]x|[sb]p|[ds]i|ip)", reg):
        return reg[1:]
    return re.sub(r"(?<=\d)[dw]$", "", reg)


def register_result(form, name, intel, text):
    # Compare general registers in order with the vector or mask registers,
    # including memory base/index and without aliasing low and high bytes.
    if not (GPR.search(intel) or GPR.search(text)):
        return "no-gpr"
    x = REGISTER.findall(intel)
    y = REGISTER.findall(text)
    if x == y:
        return "same"
    if name == "reservednop" and form.startswith("NOP_"):
        # Non-operative ModRM fields are displayed differently or omitted.
        return "reserved-nop"
    if name in ("invlpga", "vmrun", "vmload", "pvalidate", "skinit",
                "rmpadjust", "rmpupdate", "psmash") and x and not y:
        return "implicit-system"
    if re.fullmatch(r"(?:ins|outs)[bwd]", name) and not x and len(y) == 2:
        if name.startswith("ins") and y[1] == "dx" and physical(y[0]) == "di":
            return "implicit-io"
        if name.startswith("outs") and y[0] == "dx" and physical(y[1]) == "si":
            return "implicit-io"
    if re.fullmatch(r"(?:stos|scas|lods)[bwdq]", name):
        acc = dict(b="al", w="ax", d="eax", q="rax")[name[-1]]
        if y == (x + [acc] if name.startswith("stos") else [acc] + x):
            return "string-accumulator"
    if name == "bndstx" and len(x) == 3 and y == [x[0], x[2], x[1]]:
        return "mpx-index"
    if list(map(physical, x)) == list(map(physical, y)):
        if name in ("ud0", "ud1"):
            return "ud-width"
        if form == "MOV_SEG_GPR16":
            return "segment-source"
        if form == "LSL_GPRv_GPRz" and x[0] == y[0]:
            return "lsl-source"
        if name.startswith("bnd") and ("eax" in x and "rax" in y or "eip" in x and "rip" in y):
            return "mpx-address"
    raise ValueError(("register order or width", form, intel, text))


def reserved_1f(r, wire):
    return r.iclass == "NOP" and r.iform.endswith("_0F1F") and bool(wire[wire.index(b"\x0f\x1f") + 2] & 0x38)


def identity(r, wire, text, mnemonic):
    name = r.iclass.lower()
    if name.endswith("_lock"):
        require("lock" in text.split(), text)
        name = name[:-5]
    if name.startswith(("rep_", "repe_", "repne_")):
        prefix, name = name.split("_", 1)
        # XED calls both F2 and F3 REP on unconditional string operations.
        allowed = {"rep", "repne"} if prefix == "rep" else {prefix}
        require(allowed.intersection(text.split()), text)
    if name == "nop" and r.iform != "NOP_90":
        if not r.iform.endswith("_0F1F") or reserved_1f(r, wire):
            name = "reservednop"
    if cc := re.fullmatch(r"(ccmp|cfcmov|cmov|ctest|j|set|cmp)(n?be?|n?le?|n?z)(xadd)?", name):
        name = cc[1] + CC.get(cc[2], cc[2]) + (cc[3] or "")
    if r.iform.endswith("_APX_N3_ZU"):
        name = "setzu" + name[3:] if name.startswith("set") else name + "zu"
    if name == "shl" and mnemonic == "sal":
        return
    if name in ("sysexit", "getsec") and mnemonic == name + "q":
        return
    require(SPELLINGS.get(name, name) == mnemonic, (r.iclass, r.iform, text))


def logical(operand):
    # RIP-relative displacements are derived from instruction length. Preserve
    # their absolute target, including when a redundant 67 disappears on MPX.
    if operand.kind == v.Kind.MEM and operand.value.target is not None:
        return replace(operand, value=replace(operand.value, displacement=0))
    return operand


def reserved_sae(r):
    """XED admits EVEX.b on the register form of these two conversions with a
    fixed 512-bit length. Intel 361050-004 ch. 12 gives them no SAE, so Varcha
    keeps an unavailable structural record (see DIFFERENCES.psv)."""
    return (r.iclass in ("VCVTTBF162IBS", "VCVTTBF162IUBS") and "BCRC=1" in r.pattern
            and "MOD=3" in r.pattern)


# The six witnesses of those reserved slots, one per mode and IFORM. They are
# the reviewed reserved-bf16-sae category (AVX-CENSUS.md, DIFFERENCES.psv).
# Report consumers check them with check_reserved_sae instead of an available
# record's expectations.
RESERVED_SAE_WITNESSES = frozenset(
    (mode, form, data) for mode in MODES for form, data in (
        ("VCVTTBF162IBS_ZMMi8_MASKmskw_ZMMbf16_AVX512", "62f57f1868d3"),
        ("VCVTTBF162IUBS_ZMMu8_MASKmskw_ZMMbf16_AVX512", "62f57f186ad3")))


def check_reserved_sae(p, data):
    """Require the reviewed reserved-bf16-sae outcome for one witness: the full
    structural record, unavailable with an invalid-operand #UD diagnostic,
    rejected by strict decoding and refused by checked encoding."""
    i = v.decode(p, data, IP)
    d = i.x86_diagnostics()
    require(i.len == i.advance == len(data) and i.replay() == data and not i.available
            and d.invalid_operand and d.fault == v.X86Fault.INVALID_OPCODE,
            ("reserved-bf16-sae", data.hex(), i.available, d))
    strict = replace(p, options=p.options | defaults(p.mode)[3]["strict-encoding"])
    expect_failure(v.Status.INVALID, v.decode, strict, data, IP)
    expect_failure(v.Status.PROFILE, i.encode, IP)
    return i


def inspect(r, mode, chip, h, intel):
    p, selected = profile(mode, r.iform, chip)
    wire = bytes.fromhex(h)
    conflict = r.iclass == "RDPRU" and h in ("f30f01fd", "f34f0f01fd")
    no_pause = mode == 64 and r.iform == "NOP_90" and h == "f34790"
    i = v.decode(p, wire, IP)
    require(i.len == i.advance == len(wire) and i.replay() == wire, "span or replay")
    text = i.format()
    if no_pause:
        require(selected == "+no-pause" and text == "rep xchg r8d, eax", text)
    elif conflict:
        require(i.mnemonic == "rmpquery", text)
    else:
        identity(r, wire, text, i.mnemonic)
    if VECTOR.findall(intel) != VECTOR.findall(text):
        raise ValueError(("vector register order", intel, text))
    legacy_query = conflict and mode != 64
    if legacy_query or (r.iclass == "REP_MONTMUL" and r.easz == "a16") or reserved_sae(r):
        require(not i.available, "unavailable mode or address size")
        if legacy_query:
            d = i.x86_diagnostics()
            require(d.invalid_mode and d.fault == v.X86Fault.INVALID_OPCODE, d)
        try:
            i.encode()
        except v.VarchaError as error:
            require(error.status == v.Status.PROFILE, error)
            status = "rmpquery-mode" if legacy_query else "structural"
            return selected, status, i.code, i.mnemonic, text, ""
        raise ValueError("encoded unavailable form")
    require(i.available, "unavailable")
    canon = i.encode()
    built = v.Instruction.build(p, i.code, *i.operands, ip=IP, modifiers=i.modifiers)
    require(built.encode() == canon, "numeric construction disagrees")
    if canon != wire:
        j = v.decode(p, canon, IP)
        require(j.len == len(canon) and j.available and j.encode() == canon, "canonical length or bytes")
        require((i.code, i.modifiers, i.mnemonic, i.effects, i.flow) ==
                (j.code, j.modifiers, j.mnemonic, j.effects, j.flow), "canonical metadata")
        require(tuple(map(logical, i.operands)) == tuple(map(logical, j.operands)), "canonical operands")
    status = "rmpquery" if conflict else "no-pause-rexb" if no_pause else "exact" if canon == wire else "canonical"
    return selected, status, i.code, i.mnemonic, text, canon.hex()


def strict_result(r, mode, chip, h, item):
    p, _ = profile(mode, r.iform, chip)
    p = replace(p, options=p.options | defaults(mode)[3]["strict-encoding"])
    data = bytes.fromhex(h)
    reserved = bool(re.fullmatch(r"PREFETCH(?:W|_RESERVED)_0F0Dr[3-7]", r.iform))
    reserved |= reserved_1f(r, data)
    invalid = item[1] in ("structural", "rmpquery-mode") or reserved
    try:
        i = v.decode(p, data, IP)
    except v.VarchaError as error:
        require(invalid and error.status == v.Status.INVALID, error)
        return "reserved" if reserved else "invalid"
    require(not invalid and i.available and (i.len, i.code, i.mnemonic) ==
            (len(data), item[2], item[3]), ("strict", item))
    return "available"


def canonical_result(mode, h, r, intel, canon, ref):
    """Check XED's own re-decode of canonical bytes under the same chip."""
    form = r.iform
    if ref is None:
        require(mode == 16 and form in ("BNDCL_BND_GPR32", "BNDCN_BND_GPR32", "BNDCU_BND_GPR32")
                and h == "67" + canon, ("XED rejected", form, canon))
        return "mpx-register"
    new, text = ref
    if new != form:
        require(mode == 64 and r.iclass in ("PCMPISTRI64", "VPCMPISTRI64")
                and new == form.replace("STRI64_", "STRI_") and text == intel, (form, new, text))
        return "pcmpistri-wig"
    if text == intel:
        return "same"
    if re.sub(r"\b(?:addr|data)(?:16|32) ", "", intel) == re.sub(r"\b(?:addr|data)(?:16|32) ", "", text):
        return "prefix"
    # XED formats the entire immediate, including the ignored high bit
    # of the /is4 register field outside 64-bit mode.
    if r.iclass in ("VPERMIL2PD", "VPERMIL2PS") and mode != 64:
        before, a = intel.rsplit(", ", 1)
        after, b = text.rsplit(", ", 1)
        require(before == after and int(a, 0) ^ int(b, 0) == 128, (intel, text))
        return "is4"
    if mode == 64 and r.extension == "MPX" and h.startswith("67"):
        require(("[eax]" in intel and text == intel.replace("[eax]", "[rax]")) or
                ("[eip" in intel and "[rip" in text), ("MPX address", intel, text))
        return "mpx-address"
    raise ValueError((form, h, canon, intel, text))


def decoded(lines):
    for line in lines.splitlines():
        m, h, name, number, asm = line.split("\t")
        yield int(m), h, name, int(number), asm.strip()


def witnesses(args, table, assigned):
    pool = {}
    for data, source in chain(examples(args), extras(args)):
        pool.setdefault(data.hex(), source)
    require(len(pool) == 73294 and sha256("\n".join(sorted(pool)).encode()).hexdigest() == POOL_SHA,
            "wrong sample corpus, see XED-INVENTORY.md")
    found = {}
    # Collapse identical observations across chips, retaining distinct slots.
    for chip in ("ALL", "any", "PENTIUM"):
        cases = EXAMPLES["pentium-loops"].split() if chip == "PENTIUM" else pool
        for mode, h, name, n, intel in decoded(xed(args, chip, cases)):
            if chip == "PENTIUM" and mode == 64:
                continue
            require(h in pool and table[n].iform == name and (mode, n) in assigned,
                    ("undeclared XED result", mode, h, n, name))
            found.setdefault((mode, n, h), (chip, intel))
    return pool, found


def expect_failure(status, operation, *params):
    try:
        operation(*params)
    except v.VarchaError as error:
        require(error.status == status, (operation.__name__, error.status, status))
        return
    raise ValueError(f"{operation.__name__} should fail with {status.name}")


def with_lock(mode, chip, p, wire, expected, stats, canonical):
    # Moving the start back one byte keeps next-IP constant, including for
    # relative branches and RIP-relative data. F0 precedes any existing REX.
    data = b"\xf0" + wire
    strict = replace(p, options=p.options | defaults(mode)[3]["strict-encoding"])
    if len(data) > 15:
        for config in (p, strict):
            expect_failure(v.Status.INVALID, v.decode, config, data, IP - 1)
        stats[mode, "overlong"] += 1
        return
    before = v.decode(p, wire, IP)
    i = v.decode(p, data, IP - 1)
    diag = i.x86_diagnostics()
    require(i.replay() == data and i.advance == i.len == len(data), "LOCK span or replay")
    require((i.code, i.operands) == (before.code, before.operands), "LOCK changed form or operands")
    if expected is None:
        require(not i.available and diag.lock == v.X86Lock.FORBIDDEN
                and diag.fault == v.X86Fault.INVALID_OPCODE, diag)
        expect_failure(v.Status.INVALID, v.decode, strict, data, IP - 1)
        expect_failure(v.Status.PROFILE, i.encode)
        stats[mode, "forbidden"] += 1
        return
    require(i.mnemonic == expected and i.available and diag.lock == v.X86Lock.ALLOWED, (expected, diag))
    j = v.decode(strict, data, IP - 1)
    require(j.available and (j.code, j.len, j.operands) == (i.code, i.len, i.operands), "strict LOCK")
    encoded = i.encode()
    k = v.decode(strict, encoded, IP - 1)
    require(k.available and k.code == i.code and k.x86_diagnostics().lock == v.X86Lock.ALLOWED
            and k.len == len(encoded) and k.encode() == encoded, "canonical LOCK")
    require(tuple(map(logical, k.operands)) == tuple(map(logical, i.operands)), "canonical operands")
    canonical[chip, mode, encoded.hex()] = expected
    stats[mode, "allowed"] += 1
    stats[mode, "changed"] += encoded != data


def privilege_comparison(table, found):
    # The slot hash pins encodings, this hash independently pins CPL metadata.
    levels = {n: int(r.cpl) for n, r in table.items()}
    text = "\n".join(map(str, levels.values()))
    require(sha256(text.encode()).hexdigest() ==
            "ab09d9c5f899baec8cb7957670823181467ea7762ddf5dda066e51bce50bdfb4",
            "XED privilege metadata changed")
    require(Counter(levels.values()) == {0: 108, 3: 11159}, "XED CPL histogram")
    selected = {}
    for (mode, number, h), (chip, _) in found.items():
        selected.setdefault((mode, number), (h, chip))
    nominal, conditional, additional = Counter(), Counter(), Counter()
    for (mode, n), (h, chip) in selected.items():
        p, _ = profile(mode, table[n].iform, chip)
        i = v.decode(p, bytes.fromhex(h), IP)
        d = i.x86_diagnostics(3)
        if levels[n] == 0:
            nominal[mode] += 1
            if not d.requires_ring0:
                conditional[mode, i.mnemonic] += 1
                if i.mnemonic == "vmcall":
                    root = i.x86_diagnostics(3, vmx=v.X86VmxState.ROOT)
                    require(root.requires_ring0 and root.fault == v.X86Fault.GENERAL_PROTECTION,
                            (mode, n, root))
                else:
                    restricted = i.x86_diagnostics(3, monitor_user=False)
                    require(restricted.requires_ring0 and restricted.fault == v.X86Fault.INVALID_OPCODE,
                            (mode, n, restricted))
        elif d.requires_ring0:
            additional[mode, i.mnemonic] += 1
    require(len(selected) == 26942 and nominal == {16: 60, 32: 60, 64: 89}, nominal)
    require(conditional == {(m, name): count for m in MODES
                            for name, count in (("monitor", 2), ("mwait", 1), ("vmcall", 1))},
            conditional)
    require(additional == {(m, name): 1 for m in MODES
                           for name in "vmrun vmload vmsave stgi clgi skinit enclv".split()},
            additional)
    print("XED nominal CPL0", dict(nominal), "state-dependent", sum(conditional.values()),
          "additional", sum(additional.values()))


def lock_comparison(args, table, found):
    # The adapter emits only full-span successes. Preserve each original
    # chip selection and ask XED about the additional prefix independently.
    candidates = defaultdict(set)
    for (mode, number, h), (chip, _) in found.items():
        if len(h) < 30:
            candidates[chip].add("f0" + h)
    allowed = {(chip, m, wire[2:]): form.split("_", 1)[0].lower()
               for chip, batch in candidates.items()
               for m, wire, form, _, _ in decoded(xed(args, chip, sorted(batch)))}
    stats, canonical = Counter(), {}
    for (m, n, h), (chip, _) in found.items():
        p, _ = profile(m, table[n].iform, chip)
        try:
            with_lock(m, chip, p, bytes.fromhex(h), allowed.get((chip, m, h)), stats, canonical)
        except Exception as error:
            raise ValueError(("LOCK", m, n, h, chip, table[n].iform, str(error))) from error
    for chip in candidates:
        samples = sorted({h for c, m, h in canonical if c == chip})
        if not samples:
            continue
        oracle = {(m, h): name.split("_", 1)[0].lower()
                  for m, h, name, _, _ in decoded(xed(args, chip, samples))}
        for (c, m, h), expected in canonical.items():
            if c == chip:
                require(oracle.get((m, h)) == expected, ("re-encoded LOCK", c, m, h, expected))
    for mode, counts in [(16, (1738, 27634, 560, 1)), (32, (1779, 32912, 600, 1)),
                         (64, (7229, 58567, 861, 1))]:
        actual = tuple(stats[mode, k] for k in ("allowed", "forbidden", "changed", "overlong"))
        require(actual == counts, ("LOCK counts", mode, actual))
        print(f"LOCK {mode}: {actual[0]} allowed, {actual[1]} forbidden, "
              f"{actual[2]} canonical changes, {actual[3]} overlong")


ALU = re.compile(r"(?:ADC|ADD|AND|CMP|OR|SBB|SUB|TEST|XOR)(?:_LOCK)?")


def disabled(p, data, i):
    """Turning off a feature must preserve the known shape, but forbid emission."""
    j = v.decode(p, data, IP)
    require(not j.available and (j.code, j.operands, j.modifiers) == (i.code, i.operands, i.modifiers),
            ("disabled profile", p, data.hex(), i.mnemonic))
    require(j.replay() == data, ("disabled replay", data.hex()))
    expect_failure(v.Status.PROFILE, j.encode)


def family_checks(table, found):
    totals, slots, classes, ids = Counter(), defaultdict(set), defaultdict(set), defaultdict(set)
    for (m, n, h), (chip, _) in found.items():
        r = table[n]
        if r.isa_set.startswith("APX_"):
            family = "apx"
        elif r.isa_set == "3DNOW":
            family = "3dnow"
        elif "MMX" in r.isa_set or "MMX" in r.iform or r.iclass == "EMMS":
            family = "mmx"
        else:
            continue
        p, _ = profile(m, r.iform, chip)
        _, ext, _, flags = defaults(m)
        data = bytes.fromhex(h)
        i = v.decode(p, data, IP)
        require(i.available, (family, m, n, h))
        totals[family] += 1
        slots[family].add((m, n))
        classes[family].add(r.iclass)
        ids[family].add(i.code)
        if family == "3dnow":
            disabled(replace(p, extensions=p.extensions & ~(ext["3dnow"] | ext["3dnowext"])), data, i)
        else:
            disabled(replace(p, options=p.options & ~flags[family]), data, i)
        if r.isa_set == "SSSE3MMX":
            disabled(replace(p, options=p.options & ~flags["ssse3"]), data, i)
            totals["ssse3"] += 1
        if family == "apx" and r.space == "evex" and ALU.fullmatch(r.iclass):
            require("MAP=4" in r.pattern, r.pattern)
            nd, nf = (int(re.search(key + r"=([01])", r.pattern)[1]) for key in ("ND", "NF"))
            require(i.modifiers & 15 == 8 | (nd << 1) | nf and len(i.operands) == 2 + nd, (h, r.pattern))
            # The pinned operands have no zero idioms. Track carry inputs
            # separately from flag writes suppressed by NF.
            logic = r.iclass in ("AND", "OR", "XOR")
            writes = (0, 0, 0) if nf else (0xc4, 0x801, 16) if logic else (0x8d5, 0, 0)
            e = i.effects
            require((e.written, e.cleared, e.undefined_flags) == writes and not e.set
                    and e.read == int(r.iclass in ("ADC", "SBB")), ("map 4 flags", h, e))
            totals["alu"] += 1
            slots["alu"].add(n)
    require(totals == {"apx": 4150, "alu": 912, "mmx": 737, "ssse3": 118, "3dnow": 175}
            and len(slots["alu"]) == 528, totals)
    for family, expected in (("mmx", (541, 88, 103)), ("3dnow", (147, 25, 25)), ("apx", (2460, 178, 1698))):
        actual = len(slots[family]), len(classes[family]), len(ids[family])
        require(actual == expected, (family, actual))
        print(f"{family}: {actual[0]} active slots, {actual[1]} classes, {actual[2]} codes, "
              f"{totals[family]} feature exclusions")


def rex2_inputs(table, found):
    # REX2 can prefix existing map-0 instructions independently of
    # APX-specific XED slots. Start with one published witness per slot.
    samples = defaultdict(list)
    for m, n, h in found:
        if m == 64 and table[n].space == "legacy" and ALU.fullmatch(table[n].iclass):
            samples[n].append(h)
    require(len(samples) == 177, ("legacy ALU", len(samples)))
    cases = {}
    for n, rows in samples.items():
        raw = bytes.fromhex(min(rows, key=lambda h: (len(h), h)))
        pos = 0
        while raw[pos] in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3):
            pos += 1
        body = raw[pos + int(0x40 <= raw[pos] < 0x50):]
        for payload in range(128):
            h = (raw[:pos] + bytes([0xd5, payload]) + body).hex()
            require(h not in cases, ("duplicate", h))
            cases[h] = n
    return cases


def rex2_comparison(args, table, found):
    def oracle(inputs):
        return {h: (n, text) for mode, h, _, n, text in decoded(xed(args, "ALL", sorted(inputs))) if mode == 64}

    cases = rex2_inputs(table, found)
    accepted = oracle(cases)
    # Some shortest originals have a 16-bit immediate. REX2.W supersedes
    # 66h and requires two more bytes. Check both lengths independently.
    extended = {h + "0000": n for h, n in cases.items()
                if h not in accepted and "NOREX2=1" not in table[n].pattern}
    require(len(extended) == 2240 and cases.keys().isdisjoint(extended), "immediate widths")
    accepted.update(oracle(extended))
    cases.update(extended)
    p, _, _, flags = defaults(64)
    strict = replace(p, options=p.options | flags["strict-encoding"])
    off = replace(p, options=p.options & ~flags["apx"])
    stats, canonical = Counter(), {}
    apx_only = ((apx.cpuid_test("apx_f.7.1.edx.21"),),)
    for h, n in cases.items():
        r, data = table[n], bytes.fromhex(h)
        if h not in accepted:
            reserved = "NOREX2=1" in r.pattern
            require(reserved or h + "0000" in accepted, (n, h))
            expect_failure(v.Status.INVALID if reserved else v.Status.TRUNCATED, v.decode, strict, data, IP)
            stats["reserved" if reserved else "short"] += 1
            continue
        slot, intel = accepted[h]
        i = v.decode(strict, data, IP)
        require(n == slot and i.available and i.len == len(data) and i.replay() == data
                and i.modifiers & 4 and i.mnemonic == r.iclass.removesuffix("_LOCK").lower(), (n, h, intel))
        require(register_result(r.iform, i.mnemonic, intel, i.format()) == "same", (n, h, intel))
        disabled(off, data, i)
        apx.check_cpuid(i, apx_only, data)
        encoded = i.encode()
        j = v.decode(strict, encoded, IP)
        require((j.code, j.mnemonic, j.operands, j.effects, j.modifiers) ==
                (i.code, i.mnemonic, i.operands, i.effects, i.modifiers)
                and j.encode() == encoded, ("REX2 canonical", h))
        require(canonical.setdefault(encoded.hex(), (n, intel)) == (n, intel), ("canonical collision", h))
        stats["exact" if encoded == data else "changed"] += 1
    require(oracle(canonical) == canonical and len(canonical) == 2500, "REX2 canonical XED re-decode")
    require(stats == {"reserved": 256, "short": 2240, "exact": 2384, "changed": 20016}, stats)
    print("REX2 map-0 ALU", dict(stats))


def run(args):
    table, assigned, named = inventory(args)
    pool, found = witnesses(args, table, assigned)
    reached = {(m, n) for m, n, h in found}
    require(reached == assigned, ("missing XED table witnesses", sorted(assigned - reached)))
    hits, verified, strict, results, canon = Counter(), Counter(), Counter(), {}, defaultdict(set)
    stats, vectors, registers = Counter(), Counter(), Counter()
    for (m, n, h), (chip, intel) in found.items():
        try:
            item = inspect(table[n], m, chip, h, intel)
            policy = strict_result(table[n], m, chip, h, item)
        except Exception as error:
            raise ValueError((m, n, h, pool[h], table[n].iform, chip, intel, str(error))) from error
        selected, status, code, name, text, encoded = item
        hits[m, n] += 1
        stats[m, status] += 1
        if status in ("exact", "canonical"):
            verified[m, n] += 1
            if policy == "available":
                strict[m, n] += 1
            if VECTOR.search(intel):
                vectors[m] += 1
            registers[register_result(table[n].iform, name, intel, text)] += 1
        if encoded and encoded != h:
            canon[chip].add(encoded)
        results[m, n, h] = (item, policy)
    rebuilt = {(chip, m, h): (name, intel) for chip, literals in canon.items()
               for m, h, name, n, intel in decoded(xed(args, chip, sorted(literals)))}
    checked = {(m, table[n].iform) for m, n in verified}
    require(named == checked, ("unverified forms", sorted(named - checked)))
    reserved = {(m, n) for m in MODES for n, r in table.items() if reserved_sae(r)}
    require(len(reserved) == 6, ("reserved EVEX.b slots", sorted(reserved)))
    require(assigned - set(verified) == {(16, 2058), (32, 2058)} | reserved and
            table[2058].iform == "REP_MONTMUL", "unexpected unavailable slots")
    checks = Counter()
    digest = sha256()
    with ExitStack() as stack:
        def output(filename, header):
            if args.report is None:
                return lambda *row: None
            args.report.mkdir(exist_ok=True, parents=True)
            out = stack.enter_context((args.report / filename).open("w", newline="", encoding="utf-8"))
            writer = csv.writer(out, delimiter="\t", lineterminator="\n")
            writer.writerow(header.split())
            return lambda *row: writer.writerow(row)

        case = output("witnesses.tsv", "mode slot iform input source chip intel profile result "
                      "code name varcha canonical strict xed_check")
        inputs = output("inputs.tsv", "input first_source slots16 slots32 slots64")
        reached_by = defaultdict(list)
        for (m, n, h), (item, policy) in sorted(results.items()):
            chip, intel = found[m, n, h]
            encoded = item[-1]
            check = "none" if not encoded else "exact"
            if encoded and encoded != h:
                check = canonical_result(m, h, table[n], intel, encoded, rebuilt.get((chip, m, encoded)))
            checks[check] += 1
            reached_by[h, m].append(str(n))
            # Exclude display text, source locations and Varcha numeric IDs.
            fields = (m, n, table[n].iform, h, chip, item[0], item[1], item[3], encoded, policy, check)
            digest.update(("\t".join(map(str, fields)) + "\n").encode())
            case(m, n, table[n].iform, h, pool[h], chip, intel, *item, policy, check)
        for h, source in sorted(pool.items()):
            inputs(h, source, *(",".join(reached_by.get((h, m), [])) for m in MODES))
        slot = output("slots.tsv", "mode slot iform iclass isa_set extension category space "
                      "status witnesses verified strict pattern")
        counts = defaultdict(Counter)
        for n, r in table.items():
            for m in MODES:
                label = excluded(r, m) or ("verified" if verified[m, n] else "structural")
                counts[m, r.iform][label] += 1
                slot(m, n, r.iform, r.iclass, r.isa_set, r.extension, r.category, r.space,
                     label, hits[m, n], verified[m, n], strict[m, n], r.pattern)
        strict_forms = {(m, table[n].iform) for m, n in strict if strict[m, n]}
        summary = output("forms.tsv", "mode iform status verified_slots structural_slots excluded_slots strict")
        for (m, name), numbers in sorted(counts.items()):
            status = "verified" if (m, name) in checked else "excluded"
            summary(m, name, status, numbers["verified"], numbers["structural"],
                    sum(numbers.values()) - numbers["verified"] - numbers["structural"],
                    int((m, name) in strict_forms))
    require(len(strict_forms) == 24262, "unexpected strict policy")
    require(registers == {"same": 89995, "no-gpr": 38836, "string-accumulator": 401,
                          "reserved-nop": 270, "implicit-io": 183, "implicit-system": 57,
                          "ud-width": 40, "segment-source": 32, "mpx-address": 21,
                          "lsl-source": 8, "mpx-index": 4}, ("XED register shape", registers))
    require(digest.hexdigest() == RESULT_SHA, ("XED observations changed", digest.hexdigest()))
    print("mode  forms  slots  cases  exact  canonical  structural  RMPQUERY  invalid-mode  no-pause  vectors")
    for mode in MODES:
        print(mode, sum(m == mode for m, f in named), sum(m == mode for m, n in assigned),
              sum(count for (m, n), count in hits.items() if m == mode),
              *(stats[mode, s] for s in ("exact", "canonical", "structural", "rmpquery", "rmpquery-mode",
                                         "no-pause-rexb")),
              vectors[mode])
    print("Canonical XED results", sorted(checks.items()))
    print("GPR and vector order", sorted(registers.items()))
    print("Total", len(pool), "inputs,", len(found), "observations,", len(checked), "mode/IFORM pairs")
    privilege_comparison(table, found)
    family_checks(table, found)
    rex2_comparison(args, table, found)
    lock_comparison(args, table, found)

    def decode64(samples):
        return {h: (n, name, text) for mode, h, name, n, text in
                decoded(xed(args, "ALL", sorted(samples))) if mode == 64}

    check_apx_layout.check(table, found, decode64)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("oracle", "xed-tree", "xed", "iced", "llvm", "binutils"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--llvm-dis", type=Path)
    parser.add_argument("--report", type=Path, help="directory for TSV reports")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
