"""Compare installed Varcha against GNU binutils 2.45 and MD00594 revision 6.05.

Pass opcodes/micromips-opc.c as data. Each eligible pre-R6 GNU row is
checked directly. The manual supplies R6-specific encodings since GNU's
micro table is pre-R6. No source compilation or instruction execution.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import varcha as va

# Isolated wheel checks omit the script directory from sys.path. Load
# Varcha first, and expose the directory only for this sibling import.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from check_mips import (
        IP, R, S, T, U, MICRO_OLD, MICRO_NEW, integer_effects, mem, read, signed,
    )
finally:
    del sys.path[0]

SHA = "32840784764c65a649211ac3225749625a8489fb7c5ecef895dbea41a90fd2ec"
ASE = {"EVA": 4096, "XPA": 1 << 19, "TLBINV": 1 << 20}
COP2, LLB = 1 << 17, 1 << 18
EXTRA = sum(ASE.values()) | COP2 | LLB
COMPACT = (16, 17, 2, 3, 4, 5, 6, 7)


def witness(row, second):
    if row.mask <= 65535:
        fields = 0x23d if second else 0x16a
    else:
        t, s, d, h, lo = (24, 12, 24, 2, 43) if second else (8, 4, 8, 6, 3)
        if row.name in ("cfc1", "ctc1"):
            s = 31 if second else 28
        fields = t << 21 | s << 16 | d << 11 | h << 6 | lo
    return row.base | (fields & ~row.mask)


def reglist(field):
    return (((1 << min(field & 15, 8)) - 1) << 16
            | ((field & 15 == 9) << 30) | ((field & 16) << 27))


def narrow(w, r6):
    """GNU's operand mappings and the reordered R6 fields in Tables 11.16–20."""
    op, pair, short = w >> 10, w >> 7 & 7, w >> 4 & 7
    a, b, c = R(COMPACT[pair]), R(COMPACT[short]), R(COMPACT[(w >> 1) & 7])
    t, s = R(w >> 5 & 31), R(w & 31)
    low = w & 15
    if op == 1:
        return ("subu16" if w & 1 else "addu16"), ((c, a, b) if r6 else (a, c, b))
    if op == 3:
        return ("move16" if r6 else "move"), (t, s)
    if op == 9:
        return ("srl16" if w & 1 else "sll16"), (a, b, U((low >> 1) or 8))
    if op == 11:
        imm = (128, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 255, 32768, 65535)[low]
        return "andi16", (a, b, U(imm))
    if op == 19:
        if w & 1:
            val = signed(w >> 1, 9)
            val = {0: 256, 1: 257, -2: -258, -1: -257}.get(val, val)
            return "addiusp", (S(4 * val),)
        return "addius5", (t, S(signed(w >> 1, 4)))
    if op == 27:
        if w & 1:
            return "addiur1sp", (a, U(4 * (w >> 1 & 63)))
        return "addiur2", (a, b, S((1, 4, 8, 12, 16, 20, 24, -1)[low >> 1]))
    if op == 59:
        return "li16", (a, S(-1 if w & 127 == 127 else w & 127))
    if op in (35, 43, 51):
        target = T(IP + 2 + signed(w, 10 if op == 51 else 7) * 2)
        return {35: "beqz", 43: "bnez", 51: "b"}[op] + ("c16" if r6 else "16"), (
            (target,) if op == 51 else (a, target))
    if op in (18, 50):
        return ("lw" if op == 18 else "sw"), (t, mem(32, base=29, displacement=4 * (w & 31)))
    if op == 25:
        return "lw", (a, mem(32, base=28, displacement=4 * signed(w, 7)))
    if op in (2, 10, 26, 34, 42, 58):
        name = {2: "lbu", 10: "lhu", 26: "lw", 34: "sb", 42: "sh", 58: "sw"}[op]
        scale = {"b": 1, "h": 2, "w": 4}[name[1]]
        off = -1 if op == 2 and low == 15 else low * scale
        return name + "16", (R(0) if pair == 0 and op > 31 else a,
                              mem(8 * scale, base=COMPACT[short], displacement=off))
    if (r6 and op == 17 and w & 4) or (not r6 and op == 33 and not w & 1):
        m = (0, 17, 2, 3, 16, 18, 19, 20)
        d0 = (5, 5, 6, 4, 4, 4, 4, 4)[pair]
        d1 = (6, 7, 7, 21, 22, 5, 6, 7)[pair]
        return "movep", (R(d0), R(d1), R(m[(low & 3 | (low >> 3) * 4) if r6 else low >> 1]),
                         R(m[short]))
    if op != 17:
        return None
    item, extra = ((low, w >> 4 & 63) if r6 else (w >> 6 & 15, w & 63))
    group = ({0: 0, 8: 1, 1: 2, 9: 3, 2: 4, 10: 5}.get(item, 6) if r6 else item)
    if group < 4:
        return ("not16", "xor16", "and16", "or16")[group], (
            R(COMPACT[extra >> 3]), R(COMPACT[extra & 7]))
    if group <= 5:
        regs = reglist(17 + (extra >> 4))
        return ("lwm16" if group == 4 else "swm16"), (
            U(regs), mem(32 * regs.bit_count(), base=29, displacement=(extra & 15) * 4))
    if r6:
        if item == 3 and extra & 1:
            return "jrcaddiusp", (U((extra >> 1) * 4),)
        if item == 11 and extra & 1:
            return ("sdbbp16" if extra & 2 else "break16"), (U(extra >> 2),)
        return ("jrc16" if item == 3 else "jalrc16"), (t,)
    k = (w & 1023) >> 5
    if k in (12, 13, 14, 15, 16, 18):
        return {12: "jr16", 13: "jrc", 14: "jalr16", 15: "jalrs16",
                16: "mfhi16", 18: "mflo16"}[k], (s,)
    if k in (20, 22) and not w & 16:
        return ("break16" if k == 20 else "sdbbp16"), (U(low),)
    if k == 24:
        return "jraddiusp", (U(4 * (w & 31)),)
    return None


def canonical(row):
    """Expand GNU aliases, including omitted register and select fields."""
    n, a = row.name, row.args
    if n in ("ssnop", "nop", "ehb", "pause"):
        return "sll", "t,r,<"
    if n in ("li", "dli"):
        return ("ori" if a == "t,i" else "addiu"), "t,r," + a[-1]
    if n == "move":
        return {0x290: "or", 0x150: "addu", 0x58000150: "daddu"}[row.base], "d,v,t"
    if a == "p" and not n.startswith(("bc1", "bc2")):
        return {0x94000000: ("beq", "s,t,p"), 0x40400000: ("bgez", "s,p"),
                0x40e00000: ("beqzc", "s,p"), 0x40600000: ("bgezal", "s,p"),
                0x42600000: ("bgezals", "s,p")}[row.base]
    if n in ("beqz", "bnez"):
        return n[:-1], "s,t,p"
    if a in ("mb,mr,mQ", "mb,mQ"):
        return "addiupc", "mb,mQ"
    if a.startswith("t,r,+"):
        n = {"+A,+F": "dinsm", "+E,+F": "dinsu", "+A,+G": "dextm",
             "+E,+H": "dextu"}.get(a[4:], n)
    if n in ("neg", "negu", "dneg", "dnegu", "not"):
        return ("nor" if n == "not" else n.replace("neg", "sub")), "d,v,t"
    if n in ("dsrl", "dsll", "dsra", "srl", "sll", "sra"):
        n += {"t,r,>": "32", "d,t,s": "v", "d,w,s": "v"}.get(a, "")
    if a == "s" and n.startswith("j"):
        return ("jalr" if n == "j" else n.replace("jr", "jalr")), "t,s"
    if n.startswith("sync_"):
        return "sync", "1"
    if a == "s,j" and n in ("teq", "tge", "tgeu", "tlt", "tltu", "tne"):
        n = n[:3] + "i" + n[3:]
    n = {"l.s": "lwc1", "s.s": "swc1", "l.d": "ldc1", "s.d": "sdc1",
         "lcache": "lwl", "flush": "lwr", "scache": "swl", "invalidate": "swr",
         "lwm": "lwm32", "swm": "swm32"}.get(n, n)
    return n.replace("rem", "div").replace("ror", "rotr"), a


def expected(row, w, p):
    if row.mask <= 65535:
        return narrow(w, False)
    n, a = canonical(row)
    t, s, d, h = ((w >> k) & 31 for k in (21, 16, 11, 6))

    def fp(reg, width):
        paired = (width == 64 and p.mode == 32 and not p.options & (2 | 8)
                  and status(n, p) == "enabled")
        bank = 96 if paired else width
        return R(bank + reg)

    def operands():
        rel = T(IP + 4 + signed(w, 16) * 2)
        if n.startswith(("bc1", "bc2")):
            return R((128 if n[2] == "1" else 328) + (s >> 2)), rel
        if n == "addiupc":
            return R(COMPACT[t >> 2]), T(((IP & -4) + signed(w, 23) * 4) % (1 << p.mode))
        if a in ("+i", "a"):
            return T((w & 0x3ffffff) * (4 if a == "+i" else 2)),
        if n in ("break", "sdbbp", "syscall", "wait"):
            first = U(w >> 16 & 1023)
            return (first, U(w >> 6 & 1023)) if n == "break" else (first,)
        if n == "cop2":
            return U(w >> 3 & 0x7fffff),
        if n in ("di", "ei"):
            return R(s),
        if n == "sync":
            return U(s),
        if n in ("teq", "tge", "tgeu", "tlt", "tltu", "tne"):
            return R(s), R(t), U(w >> 12 & 15)
        if n == "rdhwr":
            return R(t), R(168 + s), U(0)
        if n == "rdpgpr":
            return R(t), R(296 + s)
        if n == "wrpgpr":
            return R(296 + t), R(s)
        if a.startswith("t,r,+"):
            pos = h + (32 if "+E" in a else 0)
            end = d + 1 + (32 if a[-1] in "FG" else 0)
            return R(t), R(s), U(pos), U(end - pos if "ins" in n else end)
        if a in ("t,G", "t,G,H", "t,S", "t,g"):
            if n.endswith("0"):
                return R(t), R(200 + s), U(d & 7)
            if n.endswith("2"):
                return R(t), R((264 if n in ("cfc2", "ctc2") else 232) + s)
            if n in ("cfc1", "ctc1"):
                return R(t), R(136 + s)
            return R(t), fp(s, 64 if n.startswith("d") or "hc" in n else 32)
        if a.endswith("(b)"):
            width = (0 if n in ("cache", "pref", "cachee", "prefe", "prefx", "synci") else
                     8 if n[1] == "b" else 16 if n[1] == "h" else
                     64 if n[1] in "du" or n in ("lld", "scd") else 32)
            if a.endswith("t(b)"):
                source = mem(width, base=s, index=t, scale=4 if n == "lwxs" else 1)
                return (U(d) if n == "prefx" else R(d) if n == "lwxs" else fp(d, width)), source
            if a.startswith("n,"):
                width *= reglist(t).bit_count()
            if n in ("lwp", "swp", "ldp", "sdp"):
                width *= 2
            size = 9 if "+j" in a else 12 if "~" in a else 16
            source = mem(width, base=s, displacement=signed(w, size))
            if n == "synci":
                return source,
            if a.startswith("n,"):
                return U(reglist(t)), source
            if a.startswith("k,"):
                return U(t), source
            return (R(232 + t) if n.endswith("c2") else fp(t, width) if n.endswith("c1")
                    else R(t)), source
        if a.startswith("z,"):
            return R(s), R(t)
        parts = n.split(".")
        src = 64 if parts[-1] in ("l", "d", "pl", "pu", "ps") else 32
        dst = (64 if parts[1] in ("l", "d", "ps") else 32) if parts[0] in (
            "cvt", "ceil", "floor", "trunc", "round") else src
        fields = {
            "s": R(s), "r": R(s), "v": R(s), "t": R(t), "w": R(t), "d": R(d),
            "j": S(signed(w, 16)), "i": U(w & 65535), "u": U(w & 65535),
            "p": rel, "<": U(d), ">": U(d), ".": S(signed(w >> 6, 10)),
            "M": R(128 + (d >> 2)), "S": fp(s, src), "V": fp(s, src),
            "T": fp(t, dst if a.startswith("T,") else src), "D": fp(d, dst),
            "R": fp(h, src), "x": R(h),
        }
        pattern = "M,S,T" if a == "S,T" else a
        return tuple(fields[k] for k in pattern.split(",") if k)

    return n, operands()


def feature(n):
    if n == "eretnc":
        return LLB
    if n.endswith("c2") or n.startswith(("bc2", "cop2")):
        return COP2
    return 0


def status(n, p):
    if (".ps" in n or n.endswith((".pl", ".pu"))) and not p.options & 1024:
        return "disabled"
    if (p.mode == 32 and not p.options & (2 | 8)
            and (".l." in n or n.endswith(".l") or n in ("luxc1", "suxc1"))):
        return "disabled"
    return "enabled"


def compare(p, word, size, name, args, expected_status="enabled", row=None, scope=None):
    wire = word.to_bytes(size, "big")
    if not p.options & 1:
        wire = b"".join(wire[k:k+2][::-1] for k in range(0, size, 2))
    i = va.decode(p, wire, ip=IP)
    if ((i.mnemonic, i.operands) != (name, args) or i.advance != size
            or i.available != (expected_status == "enabled") or i.replay() != wire):
        raise AssertionError(f"{word:x} expected {expected_status} {name} {args}, got "
                             f"{i.mnemonic} {i.operands} available={i.available}")
    if expected_status != "enabled":
        if expected_status != "disabled":
            raise AssertionError(f"unexpected support for {name}")
        for fn in (i.encode, lambda: va.mips_micro_make(i.code, *args, profile=p, ip=IP)):
            try:
                fn()
            except va.VarchaError as error:
                if error.status == va.Status.PROFILE:
                    continue
                raise
            raise AssertionError(f"{word:x} accepted despite missing {name} option")
        return i.code
    made = va.mips_micro_make(i.code, *args, profile=p, ip=IP)
    if scope is not None and name in scope:
        integer_effects(row, word, name, args, i, made, True)
    if (i.encode() != wire or made.encode() != wire or made.effects != i.effects
            or made.flow != i.flow or made.modifiers != i.modifiers
            or made.mips_micro_effects() != i.mips_micro_effects() or made.format() != i.format()):
        raise AssertionError(f"{word:x} round trip failed for {i.format()}")
    return i.code


def applicable(rows, bits):
    for row in rows:
        if (row.isa & {"I1", "I36"} or ("I3" in row.isa and bits == 64)
                or row.ase in ASE):
            yield row


# The GNU microMIPS table predates Release 6. Keep unchanged 32-bit
# signatures only. MD00594 revision 6.05 chapter 11 supplies the rest.
REPLACED = set("""
    addi addiupc lui daddi bc1f bc1t bc2f bc2t beq beqzc bgez bgezal bgezals
    bgtz blez bltz bltzal bltzals bne bnezc j jal jalr jalr.hb jalrs jalrs.hb
    jals jalx ddiv ddivu div divu dmult dmultu mult multu madd maddu mfhi mflo
    mthi mtlo msub msubu mul teqi tgei tgeiu tlti tltiu tnei rdhwr synci
    ldl ldr lwl lwle lwr lwre sdl sdr swl swle swr swre lwxs lwxc1 luxc1
    ldxc1 sdxc1 suxc1 swxc1 prefx cache pref ll sc lld scd ldc2 lwc2 sdc2 swc2
""".split())


def shared(n):
    return not (n in REPLACED or ".ps" in n or n.endswith((".pl", ".pu")) or n.startswith(
        ("c.", "movt", "movf", "movn", "movz", "madd.", "msub.", "nmadd.", "nmsub.")))


def release6(bits, upper):
    """Manual witnesses for new or moved wide fields, including branch splits."""
    t, s, d, k, off = (23, 12, 27, 3, -96) if upper else (7, 5, 6, 1, 21)
    regs = t << 21 | s << 16
    tri = regs | d << 11
    imm = off & 65535
    mask = (1 << bits) - 1
    dst, lhs, rhs = R(d), R(s), R(t)
    data = (dst, lhs, rhs)
    yield 0x10000000 | regs | imm, "aui", (rhs, lhs, U(imm))
    yield 0x10000000 | t << 21 | imm, "lui", (rhs, U(imm))
    yield 0x140 | tri, "seleqz", data
    yield 0x180 | tri, "selnez", data
    yield 0x1c0 | regs | k << 11, "rdhwr", (rhs, R(s + 168), U(k))
    yield 0x197c | s << 21, "dvp", (lhs,)
    yield 0x397c | s << 21, "evp", (lhs,)
    yield 0x3f | imm << 6, "sigrie", (U(imm),)
    yield 0x0f | tri | k << 9, "lsa", (*data, U(k + 1))
    yield 0x1f | tri | k << 9, "align", (*data, U(k))
    if bits == 64:
        yield 0xf0000000 | regs | imm, "daui", (rhs, lhs, U(imm))
        yield 0x42000000 | s << 16 | imm, "dati", (lhs, lhs, U(imm))
        yield 0x42200000 | s << 16 | imm, "dahi", (lhs, lhs, U(imm))
        yield 0x58000100 | tri | k << 9, "dlsa", (*data, U(k + 1))
        yield 0x5800001c | tri | k << 9, "dalign", (*data, U(k * 2))
    for base, prefix in [(0, "")] + ([(0x58000000, "d")] if bits == 64 else []):
        yield base | regs | 0xb3c, prefix + "bitswap", (lhs, rhs)
        for j, n in enumerate("mul muh mulu muhu div mod divu modu".split()):
            yield base | tri | (j << 6) | 0x18, prefix + n, data

    # Branch offsets use the end of the instruction. JIC/JIALC use a register.
    half = T(IP + 4 + off * 2)
    word = T(IP + 4 + off * 4)
    for link in range(2):
        yield (0x0f3c | link << 12 | regs), ("jalrc", "jalrc.hb")[link], (rhs, lhs)
        op = 0x80000000 | link << 29
        yield op | s << 16 | imm, ("jic", "jialc")[link], (lhs, S(off))
        yield op | t << 21 | (off & 0x1fffff), ("beqzc", "bnezc")[link], (rhs, word)
        yield 0x94000000 | link << 29 | (off & 0x3ffffff), ("bc", "balc")[link], (half,)
        op = 0x74000000 | link << 27
        yield op | (s << 21) | (t << 16) | imm, ("bovc", "bnvc")[link], (rhs, lhs, half)
        yield op | (t << 21) | imm, ("beqzalc", "bnezalc")[link], (rhs, half)
        yield op | regs | imm, ("beqc", "bnec")[link], (lhs, rhs, word)
    for major, zero, equal, other in (
            (48, "blezalc", "bgezalc", "bgeuc"), (56, "bgtzalc", "bltzalc", "bltuc"),
            (53, "bgtzc", "bltzc", "bltc"), (61, "blezc", "bgezc", "bgec")):
        op = major << 26 | t << 21 | imm
        scale = half if major in (48, 56) else word
        yield op, zero, (rhs, scale)
        yield op | (t << 16), equal, (rhs, scale)
        yield op | (s << 16), other, (lhs, rhs, word)
    for k, n in enumerate(("bc1eqzc", "bc1nezc", "bc2eqzc", "bc2nezc")):
        yield 0x41000000 | k << 21 | s << 16 | imm, n, (R((32 if k < 2 else 232) + s), half)

    # Offset sizes per the 6.01 corrections, and the per-opcode LLWP diagrams.
    yield 0x41800000 | s << 16 | imm, "synci", (mem(base=s, displacement=off),)
    for op, n, width in ((0x20006000, "cache", 0), (0x60002000, "pref", 0),
                         (0x60003000, "ll", 32), (0x6000b000, "sc", 32),
                         (0x60007000, "lld", 64), (0x6000f000, "scd", 64)):
        if width <= bits:
            yield op | regs | (off & 511), n, (rhs if width else U(t),
                                              mem(width, base=s, displacement=off))
    for sub, n, width in ((0, "lwc2", 32), (2, "ldc2", 64), (8, "swc2", 32), (10, "sdc2", 64)):
        yield 0x20000000 | regs | sub << 12 | (off & 2047), n, (
            R(232 + t), mem(width, base=s, displacement=off))
    for sub, n, width in ((0x1000, "llwp", 64), (0x9000, "scwp", 64),
                          (0x6400, "llwpe", 64), (0xa000, "scwpe", 64),
                          (0x5000, "lldp", 128), (0xd000, "scdp", 128)):
        if width <= bits * 2:
            yield 0x60000000 | regs | sub | d << 4, n, (rhs, dst, mem(width, base=s))
    for sub, n, size, scale, width in (
            (0, "addiupc", 19, 4, 0), (8, "lwpc", 19, 4, 32), (16, "lwupc", 19, 4, 32),
            (24, "ldpc", 18, 8, 64), (30, "auipc", 16, 65536, 0), (31, "aluipc", 16, 65536, 0)):
        if n in ("lwupc", "ldpc") and bits == 32:
            continue
        base = IP if n in ("auipc", "lwupc") else IP & -scale
        address = (base + scale * off) & mask
        yield (0x78000000 | t << 21 | sub << 16 | off % (1 << size)), n, (
            rhs, mem(width, target=address) if width else T(address))

    # POOL32F with both floating-point widths, all architected compare conditions.
    for q, suffix in enumerate((".s", ".d")):
        bank = 32 << q
        fp = tuple(R(bank + r) for r in (d, s, t))
        op = 0x54000000 | regs | (q << 9)
        yield op | 0x20, "rint" + suffix, fp[1:]
        yield op | 0x60, "class" + suffix, fp[1:]
        for sub, name in ((0x38, "seleqz"), (0x78, "selnez"), (0xb8, "sel"), (0x1b8, "maddf"),
                          (0x1f8, "msubf"), (3, "min"), (0x23, "mina"), (11, "max"), (43, "maxa")):
            yield op | d << 11 | sub, name + suffix, fp
        conds = "af un eq ueq lt ult le ule saf sun seq sueq slt sult sle sule"
        for k, name in enumerate((conds + " - or une ne - - - - - sor sune sne").split()):
            if name != "-":
                yield 0x54000005 | tri | q << 4 | k << 6, "cmp." + name + suffix, fp


def run(name, profile, rows, report):
    counts, ids, names, words = Counter(), set(), set(), set()
    bits = profile.mode
    r6 = bool(profile.options & 2)

    scope = frozenset() if bits == 32 else MICRO_NEW if r6 else MICRO_OLD
    integer = Counter()

    def verify(w, width, n, a, required=0, row=None):
        wanted = "disabled" if required and not profile.options & required else status(n, profile)
        for endian in (0, 1):
            p = va.Profile(va.Target.MIPS, bits, profile.options | endian)
            code = compare(p, w, width, n, a, wanted, row, scope)
            if n in scope and wanted == "enabled":
                integer[n] += 1
            if code is not None:
                ids.add(code)
                names.add(n)
        counts[wanted] += 1
        words.add((width,w))
        source = (f"GNU\t{row.line}\t{row.name}\t{row.args}\t{row.mask:08x}" if row
                  else "MD00594\t\t\t\t")
        key = "-" if code is None else f"{code:08x}"
        report.append(f"{name}\t{source}\t{w:0{width*2}x}\t{n}\t{key}\t{wanted}")

    eligible = list(applicable(rows, bits))
    if len(eligible) != (584 if bits == 64 else 508):
        raise AssertionError("GNU denominator changed")
    for row in eligible:
        if r6 and (row.mask <= 65535 or not shared(canonical(row)[0])):
            continue
        for second in (False, True):
            w = witness(row, second)
            try:
                n, a = expected(row, w, profile)
                required = (0 if r6 and n in ("eretnc", "tlbinv", "tlbinvf")
                            else ASE.get(row.ase, feature(n)))
                verify(w, 2 if row.mask <= 65535 else 4, n, a, required, row)
            except Exception as error:
                raise AssertionError(f"{name} GNU line {row.line} {row.name} {row.args} "
                                     f"0x{w:x} failed") from error
    source_rows = counts.total() // 2
    if r6:
        for second in (False, True):
            for w, n, a in release6(bits, second):
                required = 4096 if n in ("llwpe", "scwpe") else feature(n)
                verify(w, 4, n, a, required)
            for op in range(64):
                for part in range(64 if op == 17 else 1):
                    w = op << 10 | ((0x380 if second else 0x140) | part
                                     if op == 17 else (0x23d if second else 0x16a))
                    case = narrow(w, True)
                    if case:
                        verify(w, 2, *case)
    observed = (source_rows, len(words), len(ids), counts["enabled"], counts["disabled"],
                counts["unsupported"])
    baseline = {
        "micromips32": (508, 869, 347, 804, 212, 0),
        "micromips32-fp64": (508, 869, 347, 832, 184, 0),
        "micromips32-ps": (508, 869, 347, 940, 76, 0),
        "micromips64": (584, 981, 398, 980, 188, 0),
        "micromips32r6": (199, 756, 313, 766, 62, 0),
        "micromips64r6": (260, 882, 373, 924, 66, 0),
        "custom32": (508, 869, 347, 1016, 0, 0),
        "custom64": (584, 981, 398, 1168, 0, 0),
        "custom32r6": (199, 756, 313, 828, 0, 0),
        "custom64r6": (260, 882, 373, 990, 0, 0),
    }
    if bits == 64:
        if set(integer) != scope or (len(integer), integer.total()) != (
                (54, 276) if r6 else (45, 256)):
            raise AssertionError(f"{name} integer footprint coverage changed {integer}")
        print(f"{name} integer footprints {len(integer)} selectors, {integer.total()} checks")
    if observed != baseline[name]:
        raise AssertionError(f"{name} counts changed from {baseline[name]} to {observed}")
    print(f"{name} GNU {source_rows}, manual {counts.total() - source_rows * 2}, {len(words)} words, "
          f"{len(ids)} form IDs, {len(names)} names, each endian {dict(counts)}")
    return counts.total() * 2


def check_narrow():
    """Check all short prefixes, valid or reserved, for both releases."""
    for r6 in (False, True):
        total = 0
        for w in range(65536):
            if w >> 10 & 7 not in (1, 2, 3):
                continue
            entry = narrow(w, r6)
            total += int(entry is not None)
            for endian in (0, 1):
                p = va.Profile(va.Target.MIPS, 32, 64 + 2 * r6 + endian)
                if entry:
                    compare(p, w, 2, *entry)
                else:
                    try:
                        va.decode(p, w.to_bytes(2, "big" if endian else "little"))
                    except va.VarchaError as error:
                        if error.status == va.Status.UNSUPPORTED:
                            continue
                        raise
                    raise AssertionError(f"unexpected narrow instruction {w:04x}")
        if total != (20480 if r6 else 20608):
            raise AssertionError(f"unexpected narrow count {total}")
        print(f"R6={r6} narrow {total} implemented, {24576-total} unassigned per endian")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--all-narrow", action="store_true", help=check_narrow.__doc__)
    parser.add_argument("--tsv", type=Path, help="write profile witnesses with canonical form IDs")
    args = parser.parse_args()
    report = ["profile\tsource\tline\tgnu\tsignature\tmask\tword\tcanonical\tcode\tstatus"]
    rows = read(args.source, SHA, 1351)
    profiles = ("micromips32", "micromips32-fp64", "micromips32-ps", "micromips64",
                "micromips32r6", "micromips64r6")
    total = sum(run(name, va.Profile.named(va.Target.MIPS, name), rows, report) for name in profiles)
    for bits in (32, 64):
        for r6 in (False, True):
            options = 64 | EXTRA | (2 if r6 else 8 | 1024)
            total += run(f"custom{bits}{'r6' if r6 else ''}", va.Profile(va.Target.MIPS, bits, options), rows, report)
    print(f"{total} profile witnesses, both byte orders combined")
    if args.tsv:
        args.tsv.write_text("\n".join(report) + "\n", encoding="utf-8")
    if args.all_narrow:
        check_narrow()


if __name__ == "__main__":
    main()
