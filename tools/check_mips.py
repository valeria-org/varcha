"""Audit standard MIPS forms using pinned GNU binutils 2.45 source as inert data.

Pass the path to opcodes/mips-opc.c. The verifier derives natural operand
order from GNU signatures, independently interprets the fields, and compares
the installed package. It does not build binutils or execute inspected words.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

import varcha as va

SHA256 = "2c96c53cff741e103c788ce3aa89de2017466777c3ec24c2782d15956189cbd5"
IP = 0x401004
R, U, S, T = va.Operand.reg, va.Operand.imm, va.Operand.signed, va.Operand.target


@dataclass(frozen=True)
class Row:
    line: int
    name: str
    args: str
    base: int
    mask: int
    isa: frozenset[str]
    ase: str
    exclude: frozenset[str]
    flags: frozenset[str]


def read(path: Path, sha: str = SHA256, total: int = 2639) -> list[Row]:
    data = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError(f"{path} differs from pinned binutils 2.45 source")
    rows = []
    for line, text in enumerate(data.decode("utf-8").splitlines(), 1):
        if not text.startswith('{"'):
            continue
        match = re.match(r'\{"([^"]*)"\s*,\s*"(.*?)",(.+?)\}', text)
        if not match:
            raise ValueError(f"unparsed row {line}")
        name, args, rest = match.groups()
        base, mask, flags, _, isa, ase, exclude = [s.strip() for s in rest.split(",")]
        if "INSN_MACRO" not in flags:
            rows.append(Row(line, name, args, int(base, 0), int(mask, 0),
                            frozenset(isa.split("|")), ase, frozenset(exclude.split("|")),
                            frozenset(flags.split("|"))))
    if len(rows) != total:
        raise ValueError("unexpected number of physical rows")
    return rows


def applicable(rows, bits, r6):
    # INSN_UPTO masks in include/opcode/mips.h. The R6 exclusions matter.
    isa = set("I1 I2 I32 I33 I3_32 I3_33 I4_32 I4_33 I5_33".split())
    if bits == 64:
        isa.update("I3 I4 I5 I64 I65".split())
    if r6:
        isa.update("I34 I36 I37".split())
        if bits == 64:
            isa.update("I66 I68 I69".split())
    for row in rows:
        if row.exclude & isa:
            continue
        if row.isa & isa:
            yield row, "base"
        elif row.ase == "EVA" or (r6 and row.ase == "EVAR6"):
            yield row, "eva"


def outside(row, bits, r6):
    if row.name.startswith("udi"):
        return "udi"
    if row.name in ("c0", "c1"):
        return "escape"
    if r6 and row.name in ("cvt.s.pl", "cvt.s.pu", "dctr", "dctw"):
        return "removed"
    if bits == 32 and row.name == "daui":
        return "wide"
    return None


def witness(row, second):
    # Exercise both immediate signs, lower and higher registers, and tied
    # or ordered encodings. Fixed bits always come from the GNU row.
    rs, rt, rd, sa, lo = (13, 24, 27, 24, 45) if second else (4, 8, 12, 8, 3)
    if row.args == "U,s":
        rt = rd
    if row.args == "+;,p":
        rs = rt
    if row.name in ("bovc", "bnvc"):
        rs, rt = rt, rs
    if row.name in ("cfc1", "ctc1"):
        rd = 31 if second else 28
    if row.args.startswith("t,r,+"):
        sa = 2 if second else 6
    fields = rs << 21 | rt << 16 | rd << 11 | sa << 6 | lo
    return row.base | (fields & ~row.mask)


def canonical(row, r6):
    """Expand aliases and expose the operands left implicit by GNU syntax."""
    n, a = row.name, row.args
    op = row.base >> 26
    if op == 59:
        return {"lw": "lwpc", "lwu": "lwupc", "ld": "ldpc", "addiu": "addiupc",
                "lapc": "addiupc"}.get(n, n), "pcrel"
    if n in ("jalrc", "jrc"):
        return ("jialc" if n == "jalrc" else "jic"), "t,j"
    if n in ("nal", "bal") and not r6:
        return ("bgezal" if n == "bal" else "bltzal"), "s,p"
    if n == "b":
        return ("bgez", "s,p") if op == 1 else ("beq", "s,t,p")
    if n in ("beqz", "bnez", "beqzl", "bnezl"):
        return n.replace("z", ""), "s,t,p"
    if n in ("nop", "ssnop", "pause", "ehb"):
        return "sll", "d,w,<"
    if n.startswith("sync") and n != "synci":
        return "sync", "1"
    if n == "move":
        return {33: "addu", 37: "or", 45: "daddu"}[row.base], "d,v,t"
    if n in ("li", "dli"):
        return ("ori", "t,r,i") if op == 13 else ("addiu", "t,r,j")
    if n in ("neg", "negu", "dneg", "dnegu", "not"):
        return ("nor" if n == "not" else n.replace("neg", "sub")), "d,v,t"
    if n in ("rem", "remu", "drem", "dremu"):
        return n.replace("rem", "div"), "s,t"
    if n in ("dctr", "dctw"):
        return "cache", "k,o(b)"
    if a == "s" and (n.startswith("j") and row.base & 63 == 9):
        return ("jalr.hb" if n.endswith(".hb") else "jalr"), "d,s"
    if n == "j" and a == "s":
        return "jr", a
    if a == "d,w,s":
        return n + "v", a
    if a == "d,w,>":
        return n + "32", a
    if n in ("dext", "dins"):
        return n + {1: "m", 2: "u", 5: "m", 6: "u"}.get(row.base & 7, ""), a
    if a == "s,j":
        return {8: "tgei", 9: "tgeiu", 10: "tlti", 11: "tltiu",
                12: "teqi", 14: "tnei"}[row.base >> 16 & 31], a
    spelling = {
        "l.d": "ldc1", "l.s": "lwc1", "s.d": "sdc1", "s.s": "swc1",
        "c2": "cop2", "lcache": "lwl", "scache": "swl", "invalidate": "swr",
        "flush": "lwr", "dror": "drotr", "dror32": "drotr32",
        "drorv": "drotrv", "ror": "rotr", "rorv": "rotrv",
    }
    return spelling.get(n, n), a


def signed(word, bits):
    sign = 1 << (bits - 1)
    return (word & (sign - 1)) - (word & sign)


def mem(width=0, **kwargs):
    return va.Operand.mem(va.Memory(width=width, **kwargs))


def expected(row, w, bits, r6):
    """Independent field extraction in Varcha's explicit operand convention."""
    n, a = canonical(row, r6)
    mask = (1 << bits) - 1
    s, t, d, h = ((w >> k) & 31 for k in (21, 16, 11, 6))

    def rel(size):
        return T((IP + 4 + signed(w, size) * 4) & mask)

    def operands():
        if a == "pcrel":
            size, scale = {"ldpc": (18, 8), "auipc": (16, 65536),
                           "aluipc": (16, 65536)}.get(n, (19, 4))
            base = IP & -scale if n in ("ldpc", "aluipc") else IP
            addr = (base + signed(w, size) * scale) & mask
            return R(s), (mem(64 if n == "ldpc" else 32, target=addr)
                          if n.startswith("l") else T(addr))
        if n in ("break", "sdbbp", "syscall"):
            return U(w >> 6 & 0xfffff),
        if n == "cop2":
            return U(w & 0x1ffffff),
        if n == "wait":
            return U(w >> 6 & 0x7ffff),
        if n in ("di", "ei", "evp", "dvp"):
            return R(t),
        if n == "synci":
            return mem(base=s, displacement=signed(w, 16)),
        if n in ("teq", "tge", "tgeu", "tlt", "tltu", "tne"):
            return R(s), R(t), U(w >> 6 & 1023)
        if n == "rdhwr":
            return R(t), R(168 + d), U(h & 7)
        if n == "wrpgpr":
            return R(296 + d), R(t)
        if n == "rdpgpr":
            return R(d), R(296 + t)
        if a == "t,d,s":
            return R(t), R(d), mem(128 if n.endswith("dp") else 64, base=s)
        if a.endswith("(b)") or a.endswith("(d)"):
            width = (0 if n in ("cache", "pref", "cachee", "prefe", "prefx") else
                     8 if n[1] == "b" else 16 if n[1] == "h" else
                     64 if n[1] in "du" or n in ("lld", "scd") else 32)
            if a.endswith("t(b)"):
                source = mem(width, base=s, index=t, scale=1)
                if n == "prefx":
                    return U(d), source
                return R(width + (h if a[0] == "D" else d)), source
            if "+:" in a:
                source = mem(width, base=d, displacement=signed(w, 11))
            elif "+j" in a:
                source = mem(width, base=s, displacement=signed(w >> 7, 9))
            else:
                source = mem(width, base=s, displacement=signed(w, 16))
            if a.startswith("k"):
                return U(t), source
            offset = (232 if n.endswith("c2") else width if n.endswith("c1") else 0)
            return R(offset + t), source
        if a in ("a", "+i"):
            return T(((IP + 4) & ~0xfffffff) | (w & 0x3ffffff) << 2),
        if a == "+'":
            return rel(26),
        if a.startswith("-s,+"):
            return R(s), rel(21)
        if n.startswith(("bc1", "bc2")):
            if a in ("E,p", "T,p"):
                return R((232 if a[0] == "E" else 32) + t), rel(16)
            return R((128 if n[2] == "1" else 328) + (t >> 2)), rel(16)
        if a in ("-t,p", "+;,p"):
            return R(t), rel(16)
        if a.endswith(",p") and "-" in a:
            return R(s), R(t), rel(16)
        if a.startswith("t,r,+"):
            pos = h + (32 if "+E" in a else 0)
            high = d + (32 if a[-1] in "FG" else 0)
            return R(t), R(s), U(pos), U(high + 1 - (pos if "ins" in n else 0))
        if a == "s,-d,u":
            return R(s), R(s), U(w & 65535)
        if a in ("z,s,t", "z,t"):
            return R(s), R(t)
        if w >> 26 in (16, 17, 18) and a.startswith("t,"):
            if n.endswith("0"):
                return R(t), R(200 + d), U(w & 7)
            if n.endswith("2"):
                return R(t), R((264 if n in ("cfc2", "ctc2") else 232) + d), U(w & 2047)
            if n in ("cfc1", "ctc1"):
                return R(t), R(136 + d)
            return R(t), R((64 if "hc1" in n or n.startswith("d") else 32) + d)
        # Standard GNU scalar signatures. The width of a conversion result
        # follows the first format, independent of the source format.
        parts = n.split(".")
        src = 64 if parts[-1] in ("d", "l", "ps", "pl", "pu") else 32
        dst = (64 if parts[1] in ("d", "l", "ps") else 32) if parts[0] in (
            "cvt", "ceil", "floor", "trunc", "round") else src
        fields = {
            "s": R(s), "v": R(s), "r": R(s), "-s": R(s), "t": R(t), "w": R(t),
            "d": R(d), "U": R(d), "1": U(h), "i": U(w & 65535), "u": U(w & 65535),
            "j": S(signed(w, 16)), "p": rel(16), "<": U(h), ">": U(h),
            "N": R(128 + (t >> 2)), "M": R(128 + (h >> 2)),
            "S": R(src + d), "V": R(src + d), "R": R(src + s),
            "T": R(src + t), "D": R(dst + h), "+O": U(h & 7),
            "+I": U(h & 3), "+~": U(1 + (h & 3)),
        }
        pattern = "M,S,T" if a == "S,T" else a
        return tuple(fields[k] for k in pattern.split(",") if k and k != "x")

    return n, operands()


# Physical selector inventories in backends/mips/INTEGER.md. GNU aliases and
# alternate operand signatures contribute extra checks, not extra selectors.
DELAYED = frozenset("""
    beq beql bgez bgezal bgezall bgezl bgtz bgtzl blez blezl bltz bltzal bltzall
    bltzl bne bnel j jal jalr jalr.hb jalx jr jr.hb
""".split())
WIDE = frozenset("""
    dadd daddiu daddu dclo dclz dext dextm dextu dins dinsm dinsu drotr drotr32
    drotrv dsbh dshd dsll dsll32 dsllv dsra dsra32 dsrav dsrl dsrl32 dsrlv dsub
    dsubu ld lld lwu scd sd
""".split())
OLD64 = WIDE.union("daddi ddiv ddivu dmult dmultu ldl ldr sdl sdr".split())
CLASSIC = OLD64.union("""
    add addi addiu addu and andi clo clz div divu ext ins lb lbu lh lhu ll lui lw
    lwl lwr madd maddu mfhi mflo movn movz msub msubu mthi mtlo mul mult multu
    nor or ori rotr rotrv sb sc seb seh sh sll sllv slt slti sltiu sltu sra srav
    srl srlv sub subu sw swl swr wsbh xor xori
""".split())
MICRO_OLD = OLD64.union("ldm ldp sdm sdp".split())
MICRO_NEW = WIDE.union("""
    dahi dalign dati daui dbitswap ddiv ddivu dlsa dmod dmodu dmuh dmuhu dmul dmulu
    ldm ldp ldpc lldp lwupc scdp sdm sdp
""".split())


def integer_effects(row, word, name, args, decoded, made, micro):
    """Use GNU RD_n, WR_n, LM, SM and HI/LO flags or the R6 supplement.

    GNU numbers the offset and base separately. Pairs, list operands and
    partial destination reads need the additional manual rules below.
    """
    s, t, d = word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
    if micro:
        s, t = t, s
    data = read = written = hilo = 0
    partial = name in ("lwl", "lwr", "swl", "swr", "ldl", "ldr", "sdl", "sdr")
    if row:
        fields = {"s": s, "v": s, "r": s, "b": s, "t": t, "w": t, "d": d,
                  "U": d, "z": 0}
        tokens = row.args.rstrip(")").replace("(", ",").split(",")
        flags = row.flags
        for flag in flags:
            if flag == "WR_31":
                written |= 1 << 31
            elif flag.endswith(("_HI", "_LO", "_HILO")):
                kind, what = flag.split("_")
                mask = {"HI": 32, "LO": 64, "HILO": 96}[what]
                if kind in ("RD", "MOD"):
                    hilo |= mask
                if kind in ("WR", "MOD"):
                    hilo |= mask << 2
            elif flag.startswith(("RD_", "WR_", "MOD_")):
                kind, pos = flag.split("_")
                bit = 1 << fields[tokens[int(pos) - 1]]
                if kind in ("RD", "MOD"):
                    read |= bit
                if kind in ("WR", "MOD"):
                    written |= bit
        if name in DELAYED and decoded.modifiers & 3 != (3 if "CBL" in flags else 1):
            raise AssertionError(f"{name} delay mode disagrees with {flags}")
        if name in ("ins", "dins", "dinsm", "dinsu", "lwl", "lwr", "ldl", "ldr"):
            read |= 1 << t
        load = "LM" in flags
        # The old SCACHE and INVALIDATE spellings have no SM flag.
        store = "SM" in flags or row.name in ("scache", "invalidate")
        if name in ("ldp", "sdp"):
            data = 3 << t
        elif name in ("ldm", "sdm"):
            data = args[0].value
    else:
        # MD00594 6.05 manual assignments used only for new 64-bit selectors.
        load = name in ("lld", "lldp", "ldpc", "lwupc")
        store = name in ("scd", "scdp")
        if load or store:
            if name in ("lldp", "scdp"):
                data = (1 << t) | (1 << (word >> 4 & 31))
            written = 1 << t
            if store:
                read |= 1 << t
            if name not in ("ldpc", "lwupc"):
                read |= 1 << s
        else:
            written = 1 << args[0].value
            for arg in args[1:]:
                if arg.kind == va.Kind.REG:
                    read |= 1 << arg.value
    if load:
        written |= data
    if store:
        read |= data
    count = max(1, data.bit_count()) if load or store else 0
    width = args[-1].value.width if count else 0
    access = va.MipsMicroAccess if micro else va.MipsStandardAccess
    wanted = access(read & ~1, written & ~1, data, width, width // count if count else 0,
                    count, load, store, partial, False)
    for i in (decoded, made):
        actual = i.mips_micro_effects() if micro else i.mips_standard_effects()
        if actual != wanted or i.modifiers & 480 != hilo:
            raise AssertionError(f"{name} wanted {wanted} HI/LO {hilo}, got {actual} HI/LO {i.modifiers & 480}")


def compare(profile, row, r6, word, order, scope):
    wire = word.to_bytes(4, order)
    name, args = expected(row, word, profile.mode, r6)
    i = va.decode(profile, wire, ip=IP)
    if not i.available or (i.mnemonic, i.operands) != (name, args):
        raise AssertionError(f"wanted {name} {args}, got {i.mnemonic} {i.operands}, available={i.available}")
    if i.advance != 4 or i.replay() != wire or i.encode() != wire:
        raise AssertionError(f"round trip failed for {i.format()}")
    made = va.mips_standard_make(i.code, *args, profile=profile, ip=IP)
    if name in scope:
        integer_effects(row, word, name, args, i, made, False)
    if (made.encode(), made.format(), made.effects, made.modifiers, made.flow) != (
            wire, i.format(), i.effects, i.modifiers, i.flow):
        raise AssertionError(f"rebuilt {made.format()} differs from {i.format()}")
    return name


# Physical GNU table signatures, including aliases. Keep profile filtering
# and every class of exclusions visible independently of successful decodes.
COUNTS = {
    (32, False): (429, 16, 64, 2, 0, 0),
    (32, True): (349, 14, 64, 2, 2, 1),
    (64, False): (503, 16, 64, 2, 0, 0),
    (64, True): (430, 14, 64, 2, 4, 0),
}


def audit(rows, bits, r6, report):
    label = f"mips{bits}r{6 if r6 else 2}"
    options = (2 if r6 else 8 | 1024) | 4096 | (1 << 17)  # FR=1, legacy PS, EVA, COP2
    scope = frozenset() if r6 else DELAYED if bits == 32 else CLASSIC
    integer = Counter()
    checks = aliases = 0
    count, names, unique = Counter(), set(), set()
    for row, section in applicable(rows, bits, r6):
        category = outside(row, bits, r6)
        count[category or section] += 1
        context = f"{label}\t{row.line}\t{row.name}\t{row.args}\t{row.base:08x}\t{row.mask:08x}"
        if category:
            report.append(f"{context}\t{category}\t-\t-")
            continue
        words = sorted({witness(row, False), witness(row, True)})
        for word in words:
            if word & row.mask != row.base:
                raise AssertionError(f"{context} witness violates fixed bits")
            unique.add(word)
            for endian, order in enumerate(("little", "big")):
                p = va.Profile(va.Target.MIPS, bits, options | endian)
                try:
                    name = compare(p, row, r6, word, order, scope)
                    if name in scope:
                        integer[name] += 1
                except Exception as exc:
                    raise AssertionError(f"{context} {order} {word:08x}") from exc
                checks += 1
        names.add(name)
        aliases += name != row.name
        values = ",".join(f"{word:08x}" for word in words)
        report.append(f"{context}\t{section}\t{name}\t{values}")
    if not r6:
        if set(integer) != scope or (len(integer), integer.total()) != (
                (23, 134) if bits == 32 else (103, 572)):
            raise AssertionError(f"{label} integer footprint coverage changed {integer}")
        print(f"{label} integer footprints {len(integer)} selectors, {integer.total()} checks")
    keys = "base eva udi escape removed wide".split()
    if tuple(count[key] for key in keys) != COUNTS[bits, r6]:
        raise AssertionError(f"{label} changed counts {count}")
    print(f"{label}  {dict(count)}  {aliases} alternate spellings  {len(names)} names  "
          f"{len(unique)} unique words  {checks} comparisons")


def check_preset(profile, row, r6, word, order, fr0, disabled, scope):
    wire = word.to_bytes(4, order)
    name, args = expected(row, word, profile.mode, r6)
    wide_only = (".ps" in name or name in ("cvt.s.pl", "cvt.s.pu")
                 or fr0 and (".l." in name or name.endswith(".l")
                             or name in ("luxc1", "suxc1")))
    disabled |= wide_only
    if fr0 and not wide_only:
        args = tuple(R(arg.value + 32) if arg.kind == va.Kind.REG and 64 <= arg.value < 96
                     else arg for arg in args)
    i = va.decode(profile, wire, ip=IP)
    if (i.mnemonic, i.operands) != (name, args) or i.available == disabled:
        raise AssertionError(f"wanted {name} {args}, got {i.mnemonic} {i.operands}, available={i.available}")
    if i.replay() != wire:
        raise AssertionError("incorrect replay")
    if disabled:
        for attempt in (i.encode, lambda: va.mips_standard_make(
                i.code, *args, profile=profile, ip=IP)):
            try:
                attempt()
            except va.VarchaError as err:
                if err.status == va.Status.PROFILE:
                    continue
                raise
            raise AssertionError("disabled instruction encoded")
        return "disabled"
    made = va.mips_standard_make(i.code, *args, profile=profile, ip=IP)
    if i.encode() != wire or made.encode() != wire:
        raise AssertionError(f"round trip failed for {i.format()}")
    if name in scope:
        integer_effects(row, word, name, args, i, made, False)
    return "available"


def audit_presets(rows):
    """Repeat one even-register witness per row on the exact named presets."""
    for name, fr0, counts in [
            ("mips32r2", True, (336, 109, 0)),
            ("mips32r2-fp64", False, (350, 95, 0)),
            ("mips64r2", False, (420, 99, 0)),
            ("mips64r2-fp32", True, (406, 113, 0)),
            ("mips32r5-ufr", True, (336, 110, 0)),
            ("mips32r6", False, (330, 33, 0)),
            ("mips32r6-fre", False, (330, 33, 0)),
            ("mips64r6", False, (407, 37, 0))]:
        preset = va.Profile.named(va.Target.MIPS, name)
        r6 = "r6" in name
        selected = list(applicable(rows, preset.mode, r6))
        if "r5" in name:
            selected += [(row, "llb") for row in rows if "I36" in row.isa]
        count = Counter()
        scope = {"mips32r2": DELAYED, "mips64r2": CLASSIC}.get(name, frozenset())
        for row, section in selected:
            if outside(row, preset.mode, r6):
                continue
            word = witness(row, False)
            disabled = (section != "base" or word >> 26 == 18
                        or not r6 and word >> 26 in (50, 54, 58, 62))
            for endian, order in enumerate(("little", "big")):
                p = va.Profile(preset.target, preset.mode, preset.options | endian)
                try:
                    count[check_preset(p, row, r6, word, order, fr0, disabled, scope)] += 1
                except Exception as exc:
                    raise AssertionError(f"{name} {row.line} {row.name} {order} {word:08x}") from exc
        actual = tuple(count[k] for k in ("available", "disabled", "unsupported"))
        if actual != tuple(2 * n for n in counts):
            raise AssertionError(f"{name} changed counts {count}")
        print(f"{name} preset  {dict(count)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="pinned binutils opcodes/mips-opc.c")
    parser.add_argument("--tsv", type=Path, help="write the per-profile row audit")
    args = parser.parse_args()
    rows = read(args.source)
    report = ["profile\tline\tgnu\tsignature\tbase\tmask\tclass\tcanonical\twitnesses"]
    for bits, r6 in COUNTS:
        audit(rows, bits, r6, report)
    audit_presets(rows)
    if args.tsv:
        args.tsv.write_text("\n".join(report) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
