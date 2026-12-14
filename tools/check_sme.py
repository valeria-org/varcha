"""Verify an installed Varcha package against pinned LLVM MC/AArch64 fixtures.

LLVM supplies the bytes and assembler operands. Derive register effects, overlap,
address units and SVCR requirements from the source spelling using the Arm rules
in backends/arm/README.md, MOP4.md and SME-GROUPS.md. Use --outer for
SME2p2 and FP8_SME2 outer products and --groups for later group and table
operations. Never assemble externally or execute the inputs.
"""
import argparse
from collections import Counter, defaultdict
from dataclasses import fields, replace
from hashlib import sha256
from pathlib import Path
import re

from varcha import (ArmSmeChange, ArmSmeOuterArgs, ArmSmeRegister, Instruction, Memory,
                    Operand, Profile, Status, Target, VarchaError, arm_p, arm_sme_make,
                    arm_sme_outer_forms, arm_sme_outer_from_code, arm_sme_tile,
                    arm_sve_make, arm_z, decode, profile_extensions, profile_options)


LLVM = "3623fe661ae35c6c80ac221f14d85be76aa870f1"
SHA = "c15efa92cb85b7d31d5767509304f5c82eba94f186b7b0982c9d40b646e5fe58"
OUTER_SHA = "d3b5c0806d87cc07c03f2d4f2fa2d580b7e523973e43cbcc30337b121db0600d"
# SME2p3/luti6.s is from llvmorg-23.1.0. All other paths use LLVM above.
GROUPS_SHA = "1ff0ba7ef6367cdfcff6e50a09359084b0e2af73a8fc5a91af0a4ed8f7c92dc1"
GROUP_FILES = {
    "SME2p1": ("luti2", "luti4", "movaz", "zero"),
    "SME2p2": ("fmul",),
    "SME2p3": ("luti6",),
    "FP8_SME2": ("cvt", "dot", "faminmax", "fscale", "lut", "mla", "movt"),
}
SKIP = ("diagnostic", "directive", "feature", "streaming-", "fa64-", "system-regs-mpam")
OPTIONS = profile_options(Target.ARM)
EXTENSIONS = profile_extensions(Target.ARM)
BASE = Profile.named(Target.ARM, "a64")
FULL = replace(Profile.named(Target.ARM, "a64-sme2"), options=sum(OPTIONS[n] for n in (
    "sme2", "sme-i16i64", "sme-f64f64", "sme-b16b16", "sme-f16f16", "sve-b16b16", "sve-bfscale")))
OUTER = replace(FULL, extensions=sum(EXTENSIONS[n] for n in (
    "sme-mop4", "sme-tmop", "sme-f8f32", "sme-f8f16")))
GROUPS = replace(FULL, options=FULL.options | OPTIONS["fp8"] | OPTIONS["faminmax"],
                 extensions=EXTENSIONS["sme2p3"] | EXTENSIONS["sme-lutv2"] | EXTENSIONS["sme-f8f16"])
BITS = {"b": 8, "h": 16, "s": 32, "d": 64, "q": 128, None: 0}
VL = 1024  # Distinguish a scalable row from fixed 512-bit ZT0 storage.
SVL_BYTES = VL // 8


def check(label, actual, expected):
    if actual != expected:
        raise AssertionError(f"{label} expected {expected!r}, got {actual!r}")


def fixtures(root, outer=False, groups=False):
    if groups:
        paths = [root / directory / (name + ".s")
                 for directory, names in GROUP_FILES.items() for name in names]
    elif outer:
        paths = [root / "FP8_SME2/mopa.s"]
        paths.extend(p for p in (root / "SME2p2").glob("*.s")
                     if ("mop4" in p.name or "tmopa" in p.name) and "diagnostic" not in p.name)
    else:
        paths = [p for directory in ("SME", "SME2") for p in (root / directory).glob("*.s")
                 if not any(skip in p.name for skip in SKIP)]
    digest = sha256()
    rows = []
    for path in sorted(paths):
        name = path.relative_to(root).as_posix()
        data = path.read_bytes().replace(b"\r\n", b"\n")
        digest.update(name.encode() + b"\0" + data + b"\0")
        inst = None
        pending = None
        for line_no, line in enumerate(data.decode("utf-8-sig").splitlines(), 1):
            if line.startswith("// CHECK-INST:"):
                inst = " ".join(line.split(":", 1)[1].lower().split())
            elif inst and line.startswith("// CHECK-ENCODING:"):
                raw = bytes(int(b, 16) for b in line.split("[", 1)[1].split("]")[0].split(","))
                # The FileCheck here matches only a prefix. smstart.s has the full spelling.
                if name == "SME/system-regs.s" and raw == bytes.fromhex("7f4303d5"):
                    inst = "smstart sm"
                if outer or groups:
                    check("previous requirement", pending, None)
                    pending = (name, line_no, raw, inst)
                else:
                    rows.append((name, line_no, raw, inst, ()))
                inst = None
            elif pending and line.startswith("// CHECK-ERROR:"):
                requirements = line.rsplit(":", 1)[1].split()
                rows.append((*pending, requirements))
                pending = None
        check("last requirement", pending, None)
    expected = (13, GROUPS_SHA) if groups else (35, OUTER_SHA) if outer else (167, SHA)
    check("LLVM fixture fingerprint", (len(paths), digest.hexdigest()), expected)
    return rows


def split_args(args):
    depth = start = 0
    for pos, char in enumerate(args):
        if char in "{[":
            depth += 1
        elif char in "}]":
            depth -= 1
        elif char == "," and not depth:
            yield args[start:pos]
            start = pos + 1
    if args:
        yield args[start:]


def tile_mask(index, bits):
    # A tile owns one residue class among the sixteen overlapping Q tiles.
    return sum(1 << n for n in range(index, 16, bits // 8))


def required_feature(group, name, args):
    base = OPTIONS[group.lower()]
    if name in ("bfclamp", "bfmin", "bfmax", "bfminnm", "bfmaxnm"):
        return base | OPTIONS["sve-b16b16"]
    if name in ("bfmul", "bfscale"):
        return base | OPTIONS["sve-bfscale"]
    # Arm requires additional gates for 64-bit ZA accumulation even where
    # LLVM's MC test only requests SME2. Exclude horizontal and vertical moves.
    acc = re.match(r"za\d*\.([hd])", args)
    if acc and name != "mov":
        if acc[1] == "h":
            return base | OPTIONS["sme-b16b16"]
        return base | OPTIONS["sme-f64f64" if name.startswith("f") else "sme-i16i64"]
    return base


class Matrix:
    """Parse only the positive fixture grammar. No opcode selector tables."""

    def __init__(self, group, name, args, requirements, groups):
        self.name = name
        self.operands = []
        self.reads = self.writes = 0
        self.bits, self.count, self.stride = [0] * 5, [0] * 5, [0] * 5
        if requirements:
            self.meta = defaultdict(int, feature=OPTIONS["sme2"])
            for key in requirements:
                if key in EXTENSIONS:
                    self.meta["extensions"] |= EXTENSIONS[key]
                else:
                    self.meta["feature"] |= OPTIONS[key]
        else:
            self.meta = defaultdict(int, feature=required_feature(group, name, args))
        self.alias_free = name + args
        vector_movt = groups and name == "movt"
        slice_zero = groups and name == "zero"
        if name in ("smstart", "smstop", "rdsvl", "addsvl", "addspl"):
            required = 0
        elif vector_movt or slice_zero or (name == "luti6" and "zt0" in args):
            required = 3
        elif name in ("zero", "ldr", "str", "movt"):
            required = 2
        elif "za" in args or name in ("luti2", "luti4"):
            required = 3
        else:
            required = 1
        self.meta["state_required"] = required
        if name in ("smstart", "smstop"):
            mask = {"sm": 1, "za": 2, "": 3}[args]
            self.operands.append(Operand.imm(mask))
            self.meta.update(state_written=mask, state_value=mask if name == "smstart" else 0)
            self.alias_free = f"msrsvcr{args or 'smza'},#{int(name == 'smstart')}"
        elif name == "zero" and "zt0" not in args and not slice_zero:
            members = args[1:-1]
            mask = 0xffff if members == "za" else 0
            for index, suffix in re.findall(r"za(\d+)\.([hsd])", members):
                mask |= tile_mask(int(index), BITS[suffix])
            self.meta["za_written"] = mask
            self.operands.append(Operand.imm(mask & 255))
        else:
            if name == "mov":
                self.alias_free = "mova" + args
            for pos, arg in enumerate(split_args(args)):
                # The first operand is normally the destination. Merge
                # predicates, clamps and accumulator operations also read it.
                first = pos == 0
                # STMOPA is a destructive accumulator, distinct from an ST* transfer.
                outer = bool(requirements) and not groups
                write = first and (outer or not name.startswith("st"))
                merge = name.endswith("clamp") or "/m" in args or (
                    arg.startswith("za.") and name not in ("mov", "zero"))
                read = not write or merge or outer
                if name == "movaz" and arg.startswith("za"):
                    write = True
                if vector_movt and first:
                    read = "[" in arg and not arg.startswith("zt0[0,")
                    arg = arg.replace(",mulvl", "") if "[" in arg else "zt0[0]"
                self.parse(arg.strip("{}"), read, write)
        # Four 64-bit tile slices require SVL >= 256. A VGx4 array
        # operand can operate at 128 and carries no tile orientation.
        self.meta["minimum_svl"] = 256 if (self.meta["orientation"] and
            self.meta["za_bits"] == 64 and self.meta["za_slices"] == 4) else 128
        self.meta["element_bits"] = tuple(self.bits)
        self.meta["registers"] = tuple(self.count)
        self.meta["stride"] = tuple(self.stride)
        if "byte_offset" not in self.meta:
            self.meta["byte_offset"] = None
        if "transfer_bytes" not in self.meta:
            self.meta["transfer_bytes"] = None

    def add(self, operand, family, mask, read, write, bits=0):
        slot = len(self.operands)
        self.bits[slot] = bits
        self.operands.append(operand)
        if read:
            self.reads |= 1 << slot
            self.meta[family + "_read"] |= mask
        if write:
            self.writes |= 1 << slot
            self.meta[family + "_written"] |= mask

    def parse(self, arg, read, write):
        if arg.startswith("["):
            self.address(arg[1:-1])
            return
        if arg.startswith("#"):
            value = int(arg[1:])
            self.operands.append((Operand.signed if self.name.endswith(("svl", "spl"))
                                  else Operand.imm)(value))
            return
        reg, _, index = arg.rstrip("]").partition("[")
        if reg.startswith("za"):
            m = re.fullmatch(r"za(\d*)([vh]?)(?:\.([bhsdq]))?", reg)
            tile, orient, bits = m[1], m[2], BITS[m[3]]
            self.meta["za_bits"] = bits
            if tile:
                self.add(arm_sme_tile(int(tile)), "za", tile_mask(int(tile), bits), read, write, bits)
                self.meta["orientation"] = {"": 0, "h": 1, "v": 2}[orient]
            elif bits:
                # The W-indexed array occupies an implicit ZA operand.
                self.meta.update(za_read=0xffff * read, za_written=0xffff * write)
            else:
                self.meta["orientation"] = 1
                self.add(Operand.reg(ArmSmeRegister.ZA), "za", 0xffff, read, write)
        elif reg == "zt0":
            self.add(Operand.reg(ArmSmeRegister.ZT0), "zt0", 1, read, write)
        elif reg.startswith("z"):
            numbers = [int(x) for x in re.findall(r"z(\d+)", reg)]
            if "-" in reg:
                numbers = list(range(numbers[0], numbers[1] + 1))
            slot = len(self.operands)
            self.count[slot] = len(numbers)
            self.stride[slot] = (numbers[1] - numbers[0]) % 32 if len(numbers) > 1 else 1
            bits = BITS[reg.split(".")[1][0]] if "." in reg else 0
            self.add(arm_z(numbers[0]), "vector", sum(1 << k for k in numbers), read, write, bits)
        elif reg.startswith("p"):
            n = int(re.search(r"\d+", reg)[0])
            self.add(arm_p(n), "predicate", 1 << n, read, write, BITS[reg[-1]] if "." in reg else 0)
        else:
            n, mask = self.xreg(reg)
            self.add(Operand.reg(n), "gpr", mask, read, write)
        if index.startswith("w"):
            w, span, *group = index.split(",")
            n = int(w[1:])
            self.add(Operand.reg(n), "gpr", 1 << n, True, False)
            start, *end = map(int, span.split(":"))
            self.operands.append(Operand.imm(start))
            if reg.startswith("za"):
                self.meta["za_slices"] = (end[0] - start + 1) if end else 1
                self.meta["vgx"] = int(group[0][-1]) if group else 0
        elif index:
            self.operands.append(Operand.imm(int(index)))

    @staticmethod
    def xreg(reg):
        if reg == "sp":
            return 64, 1 << 31
        if reg == "xzr":
            return 63, 0
        n = int(reg[1:])
        return 32 + n, 1 << n

    def address(self, arg):
        base, *rest = arg.split(",")
        x, xm = self.xreg(base)
        self.meta["gpr_read"] |= xm
        tile = self.meta["orientation"] != 0
        fixed = self.name in ("ldr", "str")
        table = fixed and not tile
        indexed = (tile and not fixed) or (rest and rest[0].startswith("x"))
        y = scale = off = 0
        width = (512 if table else 0) if fixed else BITS[{"w": "s"}.get(self.name[-1], self.name[-1])]
        if indexed:
            y, ym = self.xreg(rest[0] if rest else "xzr")
            self.meta["gpr_read"] |= ym
            scale = width // 8
        elif not table:
            off = int(rest[0][1:]) if rest else 0
            self.meta.update(scaled=1, byte_offset=off * SVL_BYTES)
        count = 0 if table else (1 if tile else self.count[0])
        self.meta.update(memory_bits=width, memory_vectors=count, non_temporal="nt" in self.name,
                         transfer_bytes=64 if table else count * SVL_BYTES)
        bit = 1 << len(self.operands)
        if self.name.startswith("ld"):
            self.reads |= bit
        else:
            self.writes |= bit
        self.operands.append(Operand.mem(Memory(x, y, scale, off, width)))

def compact(text):
    return "".join(text.lower().split())


def expect_error(status, operation, *args):
    try:
        operation(*args)
    except VarchaError as error:
        check(operation.__name__, error.status, status)
    else:
        raise AssertionError(f"{operation.__name__} should report {status.name}")


def transitions(i, matrix):
    required = matrix.meta["state_required"]
    checked = 0
    for incoming in range(4):
        if incoming & required != required:
            expect_error(Status.CONTEXT, i.arm_sme_transition, incoming)
            continue
        new = (incoming & ~matrix.meta["state_written"]) | matrix.meta["state_value"]
        expected = ArmSmeChange(new, bool((incoming ^ new) & 1),
                                bool(new & ~incoming & 2), bool(incoming & ~new & 2))
        check(f"transition from {incoming}", i.arm_sme_transition(incoming), expected)
        checked += 1
    return checked


def system(name, raw):
    # A generic MRS/MSR keeps the complete 16-bit selector and direction.
    word = int.from_bytes(raw, "little")
    rt, selector = 32 + (word & 31), (word >> 5) & 0xffff
    field = f"s{selector >> 14}_{(selector >> 11) & 7}_c{(selector >> 7) & 15}"
    field += f"_c{(selector >> 3) & 15}_{selector & 7}"
    args = [Operand.reg(rt), Operand.reg(selector)]
    names = [f"x{rt - 32}", field]
    if name == "msr":
        args.reverse()
        names.reverse()
    return Instruction(FULL, word & 0xfff00000, tuple(args)).normalized(), name + ",".join(names)


def verify_outer(i, off, matrix, minimum, raw):
    """Rebuild with register numbers and group lengths derived from LLVM's operands."""
    f = i.arm_sme_outer_form()
    check("catalog", arm_sme_outer_from_code(i.code), f)
    check("disabled form", off.arm_sme_outer_form(), f)
    check("form requirements", (f.feature, f.extensions), (minimum.options, minimum.extensions))
    d, *regs = (op.value for op in matrix.operands)
    za = d - 672
    if "mop4" in matrix.name:
        n, m = regs
        args = ArmSmeOuterArgs.quarter(za, n - 96, m - 96)
        first = 1
    elif "tmopa" in matrix.name:
        n, m, k, index = regs
        args = ArmSmeOuterArgs.sparse(za, n - 96, m - 96, k - 96, index)
        first = 1
    else:
        pn, pm, n, m = regs
        args = ArmSmeOuterArgs.predicated(za, n - 96, m - 96, pn - 128, pm - 128)
        first = 3
    check("descriptor", (f.name, f.layout, f.tile_bits, f.source_bits, f.left_count, f.right_count),
          (matrix.name, args.layout, matrix.bits[0], matrix.bits[first], *matrix.count[first:first+2]))
    built = f.make(minimum, args, ip=0x2000)
    check("typed bytes", built.encode(), raw)
    check("typed metadata", built.arm_sme_info(), i.arm_sme_info())
    check("typed effects", built.effects, i.effects)
    if minimum.options != OPTIONS["sme2"]:
        core = replace(minimum, options=OPTIONS["sme2"])
        check("missing accumulator option", decode(core, raw).available, False)
        expect_error(Status.PROFILE, f.make, core, args)
    for bit in EXTENSIONS.values():
        if bit & minimum.extensions:
            reduced = replace(minimum, extensions=minimum.extensions & ~bit)
            check("missing extension", decode(reduced, raw).available, False)
            expect_error(Status.PROFILE, f.make, reduced, args)


def verify(group, raw, text, counts, forms, requirements, groups):
    name, _, args = text.partition(" ")
    args = compact(args)
    full = GROUPS if groups else OUTER if requirements else FULL
    i = decode(full, raw, ip=0x1000)
    check("decode", (i.mnemonic, i.available, i.advance), (name, True, 4))
    check("replay", i.replay(), raw)
    check("encoding", i.encode(), raw)
    check("relocation", i.encode(ip=0x4000), raw)
    check("preferred", compact(i.format()), compact(text))
    detail = i.arm_sme_info(VL)
    if name in ("mrs", "msr"):
        check("system metadata", detail, None)
        built, alias_free = system(name, raw)
        counts["system"] += 1
    else:
        off = decode(BASE, raw)
        check("base profile", (off.available, off.replay()), (False, raw))
        expect_error(Status.PROFILE, off.encode)
        if name == "movprfx":
            check("prefix metadata", detail, None)
            regs = [int(x[1:]) for x in args.split(",")]
            built = arm_sve_make(FULL, i.code, *(arm_z(n) for n in regs))
            sve = i.arm_sve_info()
            check("prefix masks", (sve.vector_read, sve.vector_written),
                  (1 << regs[1], 1 << regs[0]))
            alias_free = name + args
            counts["prefix"] += 1
        else:
            matrix = Matrix(group, name, args, requirements, groups)
            check("source operands", i.operands, tuple(matrix.operands))
            check("access", (i.effects.reads, i.effects.writes), (matrix.reads, matrix.writes))
            for field in fields(detail):
                check(field.name, getattr(detail, field.name), matrix.meta[field.name])
            check("disabled metadata", off.arm_sme_info(VL), detail)
            minimum = replace(BASE, options=matrix.meta["feature"], extensions=matrix.meta["extensions"])
            check("minimum feature mask", decode(minimum, raw).available, True)
            if groups:
                for key in ("options", "extensions"):
                    mask = getattr(minimum, key)
                    while mask:
                        bit = mask & -mask
                        reduced = replace(minimum, **{key: getattr(minimum, key) ^ bit})
                        check(f"missing {key} bit {bit}", decode(reduced, raw).available, False)
                        expect_error(Status.PROFILE, arm_sme_make, reduced, i.code, *matrix.operands)
                        mask ^= bit
                check("minimum profile", arm_sme_make(minimum, i.code, *matrix.operands).encode(), raw)
            elif requirements:
                verify_outer(i, off, matrix, minimum, raw)
            subset = OPTIONS["sme2" if requirements else group.lower()]
            if minimum.options != subset or minimum.extensions:
                plain = decode(replace(BASE, options=subset), raw)
                check("missing optional feature", plain.available, False)
                expect_error(Status.PROFILE, plain.encode)
                counts["optional"] += 1
            built = arm_sme_make(full, i.code, *matrix.operands, ip=0x2000)
            check("rebuilt metadata", built.arm_sme_info(VL), detail)
            alias_free = matrix.alias_free
            counts["ok"] += transitions(i, matrix)
            counts["matrix"] += 1
            forms.add(i.code)
    check("alias-free", compact(i.render(aliases=False, tokens=False).text), alias_free)
    counts["aliases"] += int(alias_free != compact(text))
    check("construction", (built.code, built.modifiers, built.operands, built.effects),
          (i.code, i.modifiers, i.operands, i.effects))
    check("reconstruction", built.encode(), raw)


def compare(root, outer=False, groups=False):
    counts, words, forms = Counter(), set(), set()
    for path, number, raw, text, requirements in fixtures(root, outer, groups):
        group = path.split("/")[0]
        try:
            verify(group, raw, text, counts, forms, requirements, groups)
        except Exception as error:
            raise AssertionError(f"{path}:{number} {raw.hex()} {text}") from error
        words.add(raw)
        counts[group] += 1
    if groups:
        check("group counts", (counts["SME2p1"], counts["SME2p2"], counts["SME2p3"], counts["FP8_SME2"],
                               len(words), len(forms), counts["matrix"], counts["ok"]),
              (258, 36, 74, 190, 483, 113, 558, 690))
        print(f"Arm SME matched {counts['matrix']} group rows, {len(words)} words, "
              f"{len(forms)} forms, {counts['ok']} valid transitions and "
              f"{4 * counts['matrix'] - counts['ok']} context errors.")
        return
    if outer:
        check("outer counts", (counts["SME2p2"], counts["FP8_SME2"], len(words), len(forms),
                               counts["matrix"], counts["ok"]), (447, 4, 451, 151, 451, 451))
        check("all new outer-product IDs", forms,
              {code for code, f in arm_sme_outer_forms().items() if f.extensions})
        print(f"Arm SME matched {len(words)} outer products across {len(forms)} new forms, "
              f"{counts['ok']} valid transitions and {4 * counts['matrix'] - counts['ok']} context errors.")
        return
    check("LLVM counts", (counts["SME"], counts["SME2"], len(words), len(forms)),
          (1479, 8901, 6397, 806))
    check("groups", (counts["matrix"], counts["system"], counts["prefix"]), (10354, 18, 8))
    check("aliases and transitions", (counts["aliases"], counts["ok"]), (1414, 12054))
    print(f"Arm SME matched {counts['SME']} SME and {counts['SME2']} SME2 rows, "
          f"{len(words)} distinct words, {len(forms)} matrix forms, "
          f"{counts['aliases']} alternate renderings.")
    print(f"SVCR checks matched {counts['ok']} valid transitions and "
          f"{4 * counts['matrix'] - counts['ok']} context errors. "
          f"{counts['optional']} rows require optional features.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aarch64", type=Path, help=f"llvm/test/MC/AArch64 at {LLVM}")
    parser.add_argument("--outer", action="store_true", help="also check SME2p2 and FP8_SME2 outer products")
    parser.add_argument("--groups", action="store_true",
                        help="also check SME2p1, SME2p2, FP8_SME2 and llvmorg-23.1.0 SME2p3 group forms")
    args = parser.parse_args()
    compare(args.aarch64)
    if args.outer:
        compare(args.aarch64, outer=True)
    if args.groups:
        compare(args.aarch64, groups=True)


if __name__ == "__main__":
    main()
