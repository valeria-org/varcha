"""Static APX encoding census for XED 65b44ab. See backends/x86/APX-CENSUS.md.

Read existing XED examples and seven fixed LLVM examples. This script neither
generates instructions from the metadata nor executes any sample bytes.
"""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from hashlib import sha256
import re
from zipfile import ZipFile

from varcha import Profile, Target, decode, profile_options

REVISION = "65b44abb914477fa25fbe78f0dcc6abd4d6586f1"
ISA = "datafiles/apx-f/"
CPUID = ISA + "cpuid-apx-f"
# ACE.1 adds an alternative to APX_F_AMX_BASE (LDTILECFG and STTILECFG).
ACE_CPUID = "datafiles/ace-1/cpuid.xed.txt"
CPUID_DIGEST = "7a12ca8c444f4f80cce461aa4f18f4b0643de00f7b6e3d5b97ea004c30c727ab"
STREAM = "tests/tests-apx/gen-enc-layer-apx-f.txt"
REFERENCE = "tests/tests-apx/test-00029/stdout.reference"
DIGEST = "690b8e122f70c9deee236e9b159facf11ed0cbc78132db7612918f7442aa340b"

# LLVM MC 21.1.0, x86_64, Intel syntax. One example per missing PATTERN.
EXTRA = {
    "62ec7c088a02": "movrs r16b, byte ptr [r18]",
    "62ec7d088b02": "movrs r16w, word ptr [r18]",
    "62ec7c088b02": "movrs r16d, dword ptr [r18]",
    "62fa7b084a1c08": "tileloaddrs tmm3, [r16 + r17]",
    "62fa79084a1c08": "tileloaddrst1 tmm3, [r16 + r17]",
    "62ff7f08f6c002000000": "rdmsr r16, 2",
    "62ff7e08f6c102000000": "wrmsrns 2, r17",
}

# Intel APX rev. 7, chapters 6-9. Gates are determined independently
# of both XED's ISA_SET labels and the Varcha implementation.
ALWAYS_N3 = frozenset(
    "ADC ADD AND OR SBB SUB XOR DEC DIV IDIV IMUL INC MUL NEG NOT "
    "RCL RCR ROL ROR SAR SHL SHLD SHR SHRD LZCNT POPCNT TZCNT".split()
)
CONDITIONAL_N3 = frozenset("ADCX ADOX ANDN BEXTR BLSI BLSMSK BLSR BZHI".split())


@dataclass(frozen=True)
class Definition:
    iclass: str
    iform: str
    label: str
    pattern: str

    def needs_n3(self):
        if self.iclass in CONDITIONAL_N3:
            return "ND=1" in self.pattern or "NF=1" in self.pattern
        return self.iclass in ALWAYS_N3 or self.iclass.startswith(
            ("CCMP", "CTEST", "CMOV", "CFCMOV", "SET")
        )

    def family(self):
        c = self.iclass
        if c.startswith(("CCMP", "CTEST")):
            return "Conditional compare and test"
        if c.startswith(("CMOV", "CFCMOV", "SET")):
            return "Conditional transfers and SETcc"
        if c in ALWAYS_N3:
            return "Scalar integer, shifts and counts"
        if c in CONDITIONAL_N3 or c in {"MULX", "PDEP", "PEXT", "RORX", "SARX", "SHLX", "SHRX"}:
            return "ADX and BMI"
        if c.startswith(("POP", "PUSH", "JMPABS")):
            return "Stack and absolute jump"
        if c.endswith("XADD"):
            return "CMPccXADD"
        if c.startswith("KMOV"):
            return "KMOV"
        if c.endswith(("MSR", "MSRNS")):
            return "Explicit MSR"
        if "TILE" in c:
            return "Tile transfers"
        if c == "MOVRS":
            return "MOVRS"
        if c in {"AADD", "AAND", "AXOR", "AOR"}:
            return "RAO-INT"
        return "Other promoted"


def members(path):
    """Pin the APX ISA and CPUID files and the paired input/output."""
    root = f"xed-{REVISION}/"
    digest = sha256()
    cpuid_digest = sha256()
    result = {}
    with ZipFile(path) as archive:
        for member in sorted(archive.infolist(), key=lambda m: m.filename):
            if not member.filename.startswith(root):
                continue
            name = member.filename[len(root):]
            cpuid = name.startswith(CPUID) and name.endswith(".xed.txt") or name == ACE_CPUID
            definition = name.startswith(ISA) and name.endswith("isa.xed.txt")
            if not (cpuid or definition or name in {STREAM, REFERENCE}):
                continue
            if len(result) >= 14 or member.file_size > 1_200_000 or name in result:
                raise ValueError(f"Unexpected member {name}")
            data = archive.read(member).replace(b"\r\n", b"\n")
            selected = cpuid_digest if cpuid else digest
            selected.update(name.encode("ascii") + b"\0" + data + b"\0")
            result[name] = data.decode("utf-8-sig")
    if digest.hexdigest() != DIGEST:
        raise ValueError("Unexpected XED APX source or fixture revision")
    if cpuid_digest.hexdigest() != CPUID_DIGEST:
        raise ValueError("Unexpected XED APX CPUID sources")
    return result


# CPUID requirements from the pinned five XED inputs. Leaf/subleaf are
# hexadecimal. Bit positions and field values are decimal. Each tuple is
# (leaf, subleaf, register, mask, value, at_least).
APX_F = (7, 1, "edx", 1 << 21, 1 << 21, False)
N3 = (0x29, 0, "ebx", 1, 1, False)


def cpuid_test(spec):
    # APX 355828-007 chapter 2 defines AVX10.1 by a minimum version.
    # This is the only multi-bit record in these files.
    if spec == "avx10_ver1.24.0.ebx[0:7]=1":
        return (0x24, 0, "ebx", 0xff, 1, True)
    if spec == "ace_vsn1.1d.2.eax[0:7]=1":
        return (0x1d, 2, "eax", 0xff, 1, True)
    match = re.fullmatch(r"\w+\.([0-9a-f]+)\.([0-9a-f]+)\.(e[abcd]x)(?:\.(\d+)|\[(\d+)\])", spec)
    if not match:
        raise ValueError(f"Unknown XED CPUID field {spec}")
    mask = 1 << int(match[4] or match[5])
    return (int(match[1], 16), int(match[2], 16), match[3], mask, mask, False)


def cpuid_groups(files, rows):
    groups = defaultdict(list)
    for name, text in files.items():
        if not name.startswith(CPUID) and name != ACE_CPUID:
            continue
        for line in text.splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            if name == ACE_CPUID and not line.startswith("XED_ISA_SET_APX_F"):
                continue
            # One line is a conjunction. Repeated labels with the AVX10
            # qualifier are separate alternatives for KMOVB/W/D/Q.
            match = re.fullmatch(r"XED_ISA_SET_(\w+)(?:, AVX10)?\s*:\s*(.+)", line)
            if not match:
                raise ValueError(f"Unexpected XED CPUID record {line}")
            group = tuple(cpuid_test(s) for s in match[2].split())
            label = match[1]
            if group.count(APX_F) != 1 or (N3 in group) != label.endswith("_N3"):
                raise ValueError(f"APX field does not match the XED label {label}")
            groups[label].append(group)
    tests = {test for choices in groups.values() for group in choices for test in group}
    counts = len(groups), sum(map(len, groups.values())), len(tests)
    if set(groups) != {row.label for row in rows} or counts != (31, 36, 28):
        raise ValueError(f"Unexpected XED CPUID labels, groups or fields {counts}")
    return groups


def expected_cpuid(row, groups):
    # Replace just the N3 requirement with the per-pattern Intel decision.
    # Sorting both levels leaves duplicated tests or alternatives detectable.
    corrected = []
    n3 = (N3,) if row.needs_n3() else ()
    for group in groups[row.label]:
        other = tuple(test for test in group if test != N3)
        corrected.append(tuple(sorted(other + n3)))
    return tuple(sorted(corrected))


def check_cpuid(inst, expected, raw):
    groups = inst.x86_cpuid()
    actual = None if groups is None else tuple(sorted(
        tuple(sorted((t.leaf, t.subleaf, t.register, t.mask, t.value, t.at_least) for t in group))
        for group in groups
    ))
    if actual != expected:
        raise ValueError(f"{raw.hex()} {inst.mnemonic} CPUID {actual}, expected {expected}")


def definitions(files):
    for name, text in files.items():
        if name.startswith(ISA) and name.endswith("isa.xed.txt"):
            for block in re.findall(r"^\{\s*\n(.*?)^\}", text, re.M | re.S):
                fields = dict(re.findall(r"^(\w+):[ \t]+([^\n]+)", block, re.M))
                yield Definition(*(fields[k] for k in ("ICLASS", "IFORM", "ISA_SET", "PATTERN")))


def records(files):
    stream = bytes.fromhex(files[STREAM])
    pos = 0
    for line in files[REFERENCE].splitlines():
        if line.startswith("#"):
            continue
        fields = line.split()
        raw = bytes.fromhex(fields[5])
        if fields[:2] != ["XDIS", f"{pos:x}:"] or not stream.startswith(raw, pos):
            raise ValueError(f"XED input differs at {pos:x}")
        yield raw, fields[4]
        pos += len(raw)
    if pos != len(stream):
        raise ValueError("Incomplete XED reference")


# This is a discriminator for the pinned, already assembled examples.
# It deliberately does not implement a general XED pattern interpreter.
MAPS = {"V0F": 1, "V0F38": 2, "V0F3A": 3, "MAP4": 4, "MAP7": 7}
REX2 = {"JMPABS": 0xa1, "PUSHP": 0x50, "POPP": 0x58}


def discriminator(row):
    fields = row.pattern.split()
    if fields[0] != "EVV":
        return ("REX2", REX2[row.iclass]), ()

    def number(tag):
        for field in fields:
            if field.startswith(tag):
                return int(field[len(tag):])
        return None

    pp = ("VNP", "V66", "VF3", "VF2").index(fields[2])
    opcode = MAPS[fields[3]], int(fields[1], 16), pp, "MOD=3" in fields
    group = re.search(r"REG\[0b([01]{3})\]", row.pattern)
    width = 1 if "W1" in fields else 0 if "W0" in fields else None
    scc = number("SCC")
    nf = None if scc is not None else number("NF=") or number("NO_SCC_NF") or 0
    return opcode, (width, int(group[1], 2) if group else None, number("ND=") or 0, nf, scc)


def lookup(index, raw):
    data = raw.removeprefix(b"\x67")
    if data[0] == 0xd5:
        key, actual = ("REX2", data[2]), ()
    else:
        prefix, p0, p1, p2, op, mr = data[:6]
        if prefix != 0x62 or p2 & 0xe0:
            raise ValueError(f"Unexpected EVEX header {raw.hex()}")
        key = p0 & 7, op, p1 & 3, mr >= 0xc0
        actual = (p1 >> 7, (mr >> 3) & 7, (p2 >> 4) & 1, (p2 >> 2) & 1, p2 & 15)
    matches = [
        row for constraints, row in index[key]
        if all(a is None or a == b for a, b in zip(constraints, actual, strict=True))
    ]
    if len(matches) != 1:
        raise ValueError(f"Expected one pattern for {raw.hex()}, found {len(matches)}")
    return matches[0]


ALIASES = {"nb": "ae", "nbe": "a", "nl": "ge", "nle": "g", "nz": "ne", "z": "e"}


def mnemonic(row):
    name = row.iclass.lower()
    match = re.fullmatch(r"(ccmp|ctest|cfcmov|cmov|cmp|set)(nbe|nle|nz|nb|nl|z)(xadd)?", name)
    if match:
        name = match[1] + ALIASES[match[2]] + (match[3] or "")
    if "ND=1" in row.pattern:
        if name.startswith("set"):
            return "setzu" + name[3:]
        if name == "imul" and re.search(r"0x6[9B] ", row.pattern):
            return "imulzu"
    if name == "shl" and "REG[0b110]" in row.pattern:
        return "sal"
    return name


def census(path):
    files = members(path)
    rows = list(definitions(files))
    index = defaultdict(list)
    for row in rows:
        key, fields = discriminator(row)
        index[key].append((fields, row))
    if (len(rows), len(set(rows)), len({r.pattern for r in rows}),
            len({r.iform for r in rows}), len({r.iclass for r in rows})) != (
            2460, 2460, 2460, 1274, 178):
        raise ValueError("Unexpected XED definition totals")

    p = Profile.default(Target.X86)
    opt = profile_options(Target.X86)
    strict = replace(p, options=p.options | opt["strict-encoding"])
    no_apx = replace(strict, options=strict.options & ~opt["apx"])
    no_n3 = replace(strict, options=strict.options | opt["no-nci-ndd-nf"])
    gates = Counter()
    codes = set()
    groups = cpuid_groups(files, rows)
    expressions = Counter()

    def compare(raw, row):
        inst = decode(strict, raw)
        if not inst.available or inst.advance != len(raw) or inst.replay() != raw:
            raise ValueError(f"Bad length, replay or availability for {raw.hex()}")
        if inst.mnemonic != mnemonic(row):
            raise ValueError(f"{raw.hex()} decoded as {inst.mnemonic}, expected {row.iclass}")
        required = expected_cpuid(row, groups)
        check_cpuid(inst, required, raw)
        expressions[required] += 1
        for profile, expected in ((p, True), (no_apx, False), (no_n3, not row.needs_n3())):
            alt = decode(profile, raw)
            if alt.available != expected:
                raise ValueError(f"APX feature decision disagrees with Intel on {row.pattern}")
            if (alt.code, alt.operands, alt.modifiers, alt.advance) != (
                    inst.code, inst.operands, inst.modifiers, inst.advance):
                raise ValueError(f"Changing the profile altered {raw.hex()}")
            check_cpuid(alt, required, raw)
        codes.add(inst.code)
        return inst

    hits = Counter()
    differences = Counter()
    for raw, label in records(files):
        row = lookup(index, raw)
        if row.label != label:
            raise ValueError(f"{raw.hex()} has label {label}, expected {row.label}")
        compare(raw, row)
        hits[row] += 1
        flags = row.needs_n3(), label.endswith("_N3")
        gates[flags] += 1
        if flags[0] != flags[1]:
            differences[label] += 1
    if Counter(hits.values()) != {1: 787, 2: 1666}:
        raise ValueError("Unexpected pattern multiplicity")
    if len({r.iclass for r in hits}) != 173 or len({r.iform for r in hits}) != 1268:
        raise ValueError("Unexpected stream ICLASS or IFORM count")
    if gates != {(True, True): 3274, (True, False): 666, (False, True): 4, (False, False): 175}:
        raise ValueError(f"Unexpected (Intel, XED) APX_NCI_NDD_NF gates {gates}")
    if differences != {"APX_F": 642, "APX_F_LZCNT": 8, "APX_F_POPCNT": 8,
                        "APX_F_BMI1": 8, "APX_F_N3": 4}:
        raise ValueError(f"Unexpected APX label differences {differences}")

    extra = set()
    for value, text in EXTRA.items():
        raw = bytes.fromhex(value)
        row = lookup(index, raw)
        inst = compare(raw, row)
        if inst.format() != text or inst.encode() != raw:
            raise ValueError(f"Expected {value} {text}, decoded {inst.format()}")
        extra.add(row)
    if set(rows) - set(hits) != extra or len(extra) != len(EXTRA):
        raise ValueError("The fixed LLVM examples must cover exactly the unseen patterns")
    if len(codes) != 1697:
        raise ValueError(f"Varcha form count changed to {len(codes)}")

    shapes = Counter()
    for expr, count in expressions.items():
        shapes[tuple(sorted(map(len, expr)))] += count
    if len(expressions) != 28 or shapes != {(1,): 19, (2,): 4005, (3,): 80, (2, 3): 22}:
        raise ValueError(f"Unexpected CPUID expressions {len(expressions)}, shapes {shapes}")

    print("Family | ICLASS | IFORM | PATTERN | XED patterns hit | XED cases | LLVM additions")
    for family in sorted({r.family() for r in rows}):
        group = {r for r in rows if r.family() == family}
        print(family, len({r.iclass for r in group}), len({r.iform for r in group}), len(group),
              len(group.intersection(hits)), sum(hits[r] for r in group), len(group & extra), sep=" | ")
    print(f"XED stream covered {len(hits)} patterns in {sum(hits.values())} cases. "
          f"LLVM added {len(extra)} patterns. Combined Varcha IDs {len(codes)}.")
    print(f"Intel APX rev. 7 and XED _N3 labels differ on {sum(differences.values())} stream rows.")
    print(f"CPUID checked {sum(expressions.values())} cases on four profiles. "
          f"{len(expressions)} expressions, group sizes {dict(sorted(shapes.items()))}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    census(parser.parse_args().archive)
