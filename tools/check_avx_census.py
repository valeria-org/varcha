"""Independent static AVX10 census. See backends/x86/AVX-CENSUS.md.

Read positive examples, never execute a test command or synthesize an
instruction from an opcode description. Requires only the installed varcha
package and the Python standard library.
"""
import argparse
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZipFile

from varcha import (Kind, Profile, Status, Target, VarchaError, X86Fault, decode,
                    profile_extensions_hi, profile_options, x86_vector_info, x86_vector_forms,
                    VectorOptions, x86_select_vector, x86_vector_candidates)


XED = "65b44abb914477fa25fbe78f0dcc6abd4d6586f1"
GROUPS = {"avx10-2": 575, "avx10-2-aux": 114, "avx10-3": 216,
          "avx10-bmm": 14, "avx10-bfly": 6}
ISA_SHA = "c786b37ab12e71bcdcc9ca672b8ac76a65ab8e3d7ebe11b1849d14bcfdcf22b2"
DIS_SHA = "413b8adb56c04b7f2d5f32cc929a4b82f06e16b246136023239494c637c3c10d"
MC_SHA = "511ad64510929bfbefa31c825812406d6d5fa6f98cbe831c7376e7c87f05aa04"
GNU_SHA = "6eef83eacad0a32602045ac0a073e10f7bb1c2fed0a0b28f481922208b00a1b8"

# Separate literal tests for the XED rows missing from the published samples.
# Low interleaves use opcodes 60/61. Truncating BF16 register b=1 fixes VL
# at 512, with no active embedded rounding or SAE.
EXTRA = {
    "6206150060f4": "vpinterleavelb xmm30,xmm29,xmm28",
    "6206152060f4": "vpinterleavelb ymm30,ymm29,ymm28",
    "6206154060f4": "vpinterleavelb zmm30,zmm29,zmm28",
    "624615006031": "vpinterleavelb xmm30,xmm29,xmmword ptr [r9]",
    "624615206031": "vpinterleavelb ymm30,ymm29,ymmword ptr [r9]",
    "624615406031": "vpinterleavelb zmm30,zmm29,zmmword ptr [r9]",
    "6206150061f4": "vpinterleavelw xmm30,xmm29,xmm28",
    "6206152061f4": "vpinterleavelw ymm30,ymm29,ymm28",
    "6206154061f4": "vpinterleavelw zmm30,zmm29,zmm28",
    "624615006131": "vpinterleavelw xmm30,xmm29,xmmword ptr [r9]",
    "624615206131": "vpinterleavelw ymm30,ymm29,ymmword ptr [r9]",
    "624615406131": "vpinterleavelw zmm30,zmm29,zmmword ptr [r9]",
    "62f57f1868d3": "vcvttbf162ibs zmm2,zmm3",
    "62f57f186ad3": "vcvttbf162iubs zmm2,zmm3",
}
# XED declares EVEX.b on these register forms with a fixed 512-bit length.
# Intel 361050-004 ch. 12 gives the truncating BF16 conversions no SAE and
# LLVM rejects them. Varcha keeps a structural, unavailable record.
RESERVED = {"62f57f1868d3", "62f57f186ad3"}

# LLVM's disassembler expectations disagree with XED and Intel 361050-004,
# ch. 13. Check the precise upstream wording and the architectural result.
COPY = {
    "62f17d08d6ca": ("vmovd xmm1,xmm2", "vmovd xmm2,xmm1"),
    "62a17d08d6ee": ("vmovd xmm21,xmm22", "vmovd xmm22,xmm21"),
    "62f57e087eca": ("vmovw xmm1,xmm2", "vmovw xmm2,xmm1"),
    "62a57e087eee": ("vmovw xmm21,xmm22", "vmovw xmm22,xmm21"),
    "62f57e087e29": ("vmovw dword ptr [ecx],xmm5", "vmovw word ptr [ecx],xmm5"),
    "62657e087e29": ("vmovw dword ptr [rcx],xmm29", "vmovw word ptr [rcx],xmm29"),
}
# Fixed malformed inputs spanning register b, broadcast, zeroing, masks,
# vvvv, and reserved vector length. No mutation of fixture instructions.
INVALID = (
    "62f5651858d4", "62f5656858d4", "62f5658858d4", "62a5750851f7",
    "62f5740837443701", "62f57c1837443701", "62f57c8837443701",
    "6205974176f4", "6205975076f4", "6205964076f4",
    "62f6542980f4", "62f654388031", "62f6740881f5",
    "62f3d509dcf47b", "62f3d518dc317b", "62f3d518dcf47b",
)


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def pinned(files, expected):
    digest = sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + files[name].replace(b"\r\n", b"\n") + b"\0")
    require(digest.hexdigest() == expected, "source fingerprint mismatch, see AVX-CENSUS.md")
    return {p: b.decode("utf-8-sig").replace("\r\n", "\n") for p, b in files.items()}


@dataclass(frozen=True)
class Pattern:
    source: str
    group: str
    name: str
    label: str
    tokens: frozenset
    operands: tuple
    flags: str

    def accepts(self, mode, p0, p1, p2):
        t = self.tokens
        ll = p2 >> 5 & 3
        return not (
            "mode64" in t and mode != 64 or "not64" in t and mode == 64
            or "MASK=0" in t and p2 & 7 or "ZEROING=0" in t and p2 & 128
            or "EVEXR4_ONE()" in t and not p0 & 16
            or "NOEVSR" in t and (p1 & 120 != 120 or not p2 & 8)
            or "W0" in t and p1 & 128 or "W1" in t and not p1 & 128
            or "BCRC=1" in t and not p2 & 16 or "BCRC=0" in t and p2 & 16
            or "VL128" in t and ll != 0 or "VL256" in t and ll != 1
            or "VL512" in t and ll != 2
        )


CPUID = {
    "avx10_enabled": "avx10", "avx10_ver2": "avx10-2", "avx10_ver3": "avx10-3",
    "avx10_v1_aux": "avx10-1-aux", "avx10_v2_aux": "avx10-2-aux",
    "avx10_bmm": "avx10-bmm", "avx10_vpmldsabflydq": "avx10-bfly",
}
MAPS = {"V0F": 1, "V0F38": 2, "V0F3A": 3, "MAP5": 5, "MAP6": 6}


def read_xed(path):
    files = {}
    with ZipFile(path) as archive:
        for entry in archive.namelist():
            name = entry.removeprefix(f"xed-{XED}/")
            parts = name.split("/")
            if (len(parts) == 3 and parts[0] == "datafiles" and parts[1] in GROUPS
                    and name.endswith(("-isa.xed.txt", "/cpuid.xed.txt"))):
                files[name] = archive.read(entry)
    index, gates, counts = defaultdict(list), defaultdict(list), Counter()
    for path, text in pinned(files, ISA_SHA).items():
        if path.endswith("/cpuid.xed.txt"):
            for line in text.splitlines():
                if line.strip().startswith("XED_ISA_SET_"):
                    key, _, words = line.partition(":")
                    label = key.split(",")[0].strip().removeprefix("XED_ISA_SET_")
                    gates[label].append(tuple(CPUID[s.split(".")[0]] for s in words.split()))
            continue
        group = path.split("/")[1]
        for match in re.finditer(r"^\{\s*\n(.*?)^\}", text, re.M | re.S):
            fields = dict(re.findall(r"^[ \t]*(\w+)[ \t]*:[ \t]*([^\n]+)", match[1], re.M))
            tokens = fields["PATTERN"].split()
            loc = f"{path}:{text.count(chr(10), 0, match.start()) + 1}"
            require(tokens[0] == "EVV" and "UBIT=1" in tokens, loc)
            opcode = int(tokens[1], 16)
            pp = ("VNP", "V66", "VF3", "VF2").index(tokens[2])
            key = MAPS[tokens[3]], opcode, pp, "MOD=3" in tokens
            operands = tuple(x for x in fields["OPERANDS"].split() if "MASK1()" not in x)
            pattern = Pattern(loc, group, fields["ICLASS"], fields["ISA_SET"],
                              frozenset(tokens), operands, fields.get("FLAGS", ""))
            index[key].append(pattern)
            counts[group] += 1
    require(counts == GROUPS, counts)
    require(set(gates) == {p.label for values in index.values() for p in values}, "ISA_SET")
    return index, gates


def matches(index, mode, data):
    if data[0] != 0x62 or len(data) < 6:
        return []
    _, p0, p1, p2, opcode, mr = data[:6]
    if p1 & 4 == 0 or p2 & 128 and not p2 & 7:
        return []
    key = p0 & 7, opcode, p1 & 3, mr >= 192
    return [p for p in index.get(key, ()) if p.accepts(mode, p0, p1, p2)]


def examples(args):
    dis = args.llvm_dis or args.llvm.parent / "Disassembler" / "X86"
    names = ("avx10.2-bf16", "avx10.2-com-ef", "avx10.2-copy", "avx10.2-satcvt",
             "avx10.2-satcvtds", "avx10.2convert", "avx10.2minmax", "avx10_2ni",
             "avx512bmm")
    files = {f"{stem}-{m}.txt": (dis / f"{stem}-{m}.txt").read_bytes()
             for m in (32, 64) for stem in names}
    for name, text in pinned(files, DIS_SHA).items():
        asm = None
        for line, value in enumerate(text.splitlines(), 1):
            if "INTEL:" in value:
                asm = value.partition("INTEL:")[2].strip()
            if value.strip().startswith("0x"):
                data = bytes(int(x, 16) for x in re.findall(r"0x[\da-fA-F]{2}", value))
                require(asm and data, (name, line))
                yield f"{name}:{line}", 32 if "-32" in name else 64, data, asm
                asm = None

    names = ("avx10_v2_aux-intel-32.s", "avx10_v2_aux-intel-64.s",
             "avx10.2-copy-32-intel.s", "avx10.2-copy-64-intel.s")
    files = {n: (args.llvm / n).read_bytes() for n in names}
    for name, text in pinned(files, MC_SHA).items():
        asm = None
        for line, value in enumerate(text.splitlines(), 1):
            if "CHECK:" not in value:
                continue
            body = value.partition("CHECK:")[2].strip()
            if "encoding:" not in body:
                asm = body
                continue
            data = bytes(int(x, 16) for x in re.findall(r"0x[\da-fA-F]{2}", body))
            require(asm and data, (name, line))
            yield f"{name}:{line}", 32 if "-32" in name else 64, data, asm
            asm = None

    names = ("avx10_3-int4-fp4", "avx10_3-cvt-bf16", "avx10_3-vpinterleave",
             "avx10-vpmldsabflydq")
    paths = [f"{p}{stem}-intel.d" for p in ("", "x86-64-") for stem in names]
    files = {n: (args.binutils / n).read_bytes() for n in paths}
    for name, text in pinned(files, GNU_SHA).items():
        for line, value in enumerate(text.splitlines(), 1):
            if "]*62 " in value:
                raw, asm = value.split("[ \t]*")[-2:]
                mode = 64 if name.startswith("x86-64-") else 32
                yield f"{name}:{line}", mode, bytes.fromhex(raw), asm.strip()

    for hx, asm in EXTRA.items():
        yield "literal/" + hx, 64, bytes.fromhex(hx), asm


def normalized(asm, data):
    text = asm.replace("\\", "").lower().replace("{evex}", "").replace("vbitrevb ", "vbitrev ")
    text = re.sub(r"\b0x[0-9a-f]+\b", lambda m: str(int(m[0], 16)), text)
    text = re.sub(r"\b([1248])\s*\*\s*([a-z]\w+)\b", r"\2*\1", text)
    text = re.sub(r"\s+", "", text)
    if "wordbcst" in text:
        text = text.replace("wordbcst", "wordptr")
        if "{1to" not in text:
            text += "{1to" + str(8 << (data[3] >> 5 & 3)) + "}"
    return text


def expect_error(status, operation, *args):
    try:
        operation(*args)
    except VarchaError as error:
        require(error.status == status, (operation.__name__, error.status, status))
    else:
        raise ValueError(f"{operation.__name__} should fail with {status.name}")


def check_positive(profile, ordinary, data, asm):
    ins = decode(profile, data)
    require(ins.available and ins.len == ins.advance == len(data), "length or availability")
    require(ins.replay() == data, "exact replay")
    require(decode(ordinary, data + b"\x90") == replace(ins, profile=ordinary),
            "strict and default records differ")
    require(ins.encode().hex() == data.hex(), "canonical encoding")
    if data.hex() in COPY:
        source, corrected = COPY[data.hex()]
        require(normalized(source, data) == normalized(asm, data), asm)
        asm = corrected
    actual = ins.format()
    require(normalized(actual, data) == normalized(asm, data), (actual, asm))
    return ins


def check_reserved(profile, ordinary, data, asm):
    expect_error(Status.INVALID, decode, profile, data)
    ins = decode(ordinary, data)
    require(not ins.available and ins.len == ins.advance == len(data), "reserved EVEX.b record")
    diagnostic = ins.x86_diagnostics()
    require(diagnostic.invalid_operand and diagnostic.fault == X86Fault.INVALID_OPCODE, diagnostic)
    require(ins.replay() == data, "exact replay")
    expect_error(Status.PROFILE, ins.encode)
    actual = ins.format()
    require(normalized(actual, data) == normalized(asm, data), (actual, asm))
    return ins


def check_operands(pattern, data, ins):
    args, tokens = pattern.operands, pattern.tokens
    require(ins.mnemonic.upper() == pattern.name, (ins.mnemonic, pattern.name))
    require(len(ins.operands) == len(args), (ins.operands, args))
    details = ins.x86_details()
    imm = (len(data) - 1, 1) if "UIMM8()" in tokens else None
    require(details.opcode == (4, 1) and details.modrm == 5
            and details.immediate == imm and details.immediate2 is None, details)
    reads = writes = 0
    for j, (op, arg) in enumerate(zip(ins.operands, args)):
        role = arg.split(":")[1]
        if "r" in role:
            reads |= 1 << j
        if "w" in role:
            writes |= 1 << j
        if arg.startswith("MEM"):
            require(op.kind == Kind.MEM, (arg, op))
            suffix = pattern.label.rsplit("_", 1)[1]
            width = int(suffix) if suffix.isdigit() else 128
            if data[3] & 16 or "NELEM_ONE()" in tokens:
                size = next(s for s in tokens if s.startswith("ESIZE_"))
                width = int(size.split("_")[1])
            elif "NELEM_QUARTERMEM()" in tokens:
                width //= 4
            elif "NELEM_HALF()" in tokens or "NELEM_HALFMEM()" in tokens:
                width //= 2
            require(op.value.width == width, (op.value.width, width))
        elif arg.startswith("IMM"):
            require(op.kind == Kind.IMM and op.value == data[-1], (arg, op))
        else:
            require(op.kind == Kind.REG, (arg, op))

    # XED lists the mask separately. Only a merging vector destination
    # consumes its previous value. BFLY's imm8 bit 3 selects overwrite.
    if data[3] & 7 and not data[3] & 128 and "MASK_R()" not in args[0]:
        reads |= 1
    if pattern.name == "VPMLDSABFLYDQ" and data[-1] & 8:
        reads &= ~1
    effects = ins.effects
    require((effects.reads, effects.writes) == (reads, writes), (effects, reads, writes))
    written = cleared = 0
    if pattern.flags:
        require(pattern.flags.split() == "MUST [ zf-mod pf-mod cf-mod of-0 sf-0 af-0 ]".split(),
                pattern.flags)
        # Intel 361050-004 ch. 8 overrides XED's plain compare flags for COMX.
        if pattern.label == "AVX512_COM_EF_SCALAR":
            written, cleared = 0x8c5, 0x10
        else:
            written, cleared = 0x45, 0x890
    require((effects.written, effects.cleared) == (written, cleared)
            and not (effects.read | effects.set | effects.undefined_flags), effects)


def check_profiles(pattern, gates, bits, minimal, data, original, profiles, reserved=False):
    # A reserved record is checked under the same profiles without strict
    # decoding. It stays unavailable even with every required bit.
    if reserved:
        minimal = replace(minimal, options=0)
    expect_error(Status.TRUNCATED, decode, minimal, data[:-1])
    for names in gates[pattern.label]:
        enabled = sum(bits[name] for name in names)
        for omit in (None, *names):
            hi = enabled if omit is None else enabled & ~bits[omit]
            alt = decode(replace(minimal, extensions_hi=hi), data)
            require(alt.available == (omit is None and not reserved), (names, omit, alt.available))
            require((alt.code, alt.operands) == (original.code, original.operands), alt)
            if omit is None and not reserved:
                require(alt.encode() == original.encode(), "minimal profile encoding")
            else:
                expect_error(Status.PROFILE, alt.encode)
            profiles[pattern.group, omit is None] += 1


def check_selection(ins, info, candidates):
    # A shorter equivalent opcode can change the form key and direction.
    # Require the same operands, effects, vector width and EVEX controls.
    address = ins.modifiers & 0xff20 if any(o.kind == Kind.MEM for o in ins.operands) else 0
    options = VectorOptions(bits=info.form.bits, evex=info.options, address=address)
    selected = x86_select_vector(ins.mnemonic, *ins.operands, profile=ins.profile, options=options)
    data = selected.encode(ins.origin.ip)
    rebuilt = decode(ins.profile, data, ip=ins.origin.ip)
    candidate = candidates[rebuilt.code]
    # The selector may prefer an older encoding outside the AVX10 catalog.
    expected = replace(options, prefix=candidate.prefix)
    require(VectorOptions.of(rebuilt) == expected and VectorOptions.of(selected) == expected,
            ("changed selector constraints", candidate, expected, VectorOptions.of(rebuilt)))
    require(not selected.bytes and rebuilt.available and selected.code == rebuilt.code
            and rebuilt.mnemonic == ins.mnemonic and rebuilt.operands == ins.operands
            and rebuilt.effects == ins.effects and selected.effects == ins.effects
            and candidate.bits == info.form.bits
            and len(data) <= len(ins.encode()), ("mnemonic selection", ins.format(), rebuilt.format()))


def extra_catalog(args, catalog, vector_choices):
    """Cover ACE, AMX-AVX512, SM4 and MOVRS outside the five AVX10 groups."""
    files = {f"x86-64-{key}-intel.d": (args.binutils / f"x86-64-{key}-intel.d").read_bytes()
             for key in ("ace_op_fp", "ace_v1", "ace_v2", "amx-avx512")}
    for name in ("sm4-evex-32-intel.s", "sm4-evex-64-intel.s", "movrs-avx10-intel-64.s"):
        files[name] = (args.llvm / name).read_bytes()
    codes = set()
    count = controls = 0
    digest = "a14eec6e322fc75459639f21cefbda2cb780fbfc9075f495a0ed14ac1d6cec33"
    for name, text in pinned(files, digest).items():
        mode = 32 if "-32" in name else 64
        p = replace(Profile.default(Target.X86), mode=mode)
        for line in text.splitlines():
            if name.endswith(".d"):
                row = re.search(r"\*((?:62|c4)(?: [0-9a-f]{2})+)", line)
                if not row:
                    continue
                data = bytes.fromhex(row[1])
            elif "CHECK:" in line and "encoding: [" in line:
                data = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", line))
            else:
                continue
            ins = decode(p, data)
            info = x86_vector_info(ins)
            if info is None and ins.mnemonic in ("ldtilecfg", "sttilecfg", "tilezero", "tilerelease"):
                controls += 1
                continue
            require(info is not None and info.form == catalog.get(ins.code), (name, data.hex()))
            check_selection(ins, info, vector_choices)
            rebuilt = info.form.build(*ins.operands, profile=p, options=info.options)
            require(rebuilt.encode() == data and rebuilt.effects == ins.effects, (name, data.hex()))
            codes.add(ins.code)
            count += 1
    require((count, controls, len(codes)) == (182, 4, 53), (count, controls, len(codes)))
    # LLVM MC 21.1.0, vmovrs{b,w,d,q} {x,y}mm2, {x,y}mmword ptr [rbx].
    # The upstream MOVRS test file contains only ZMM cases.
    p = Profile.default(Target.X86)
    for hx in ("62f57f086f13", "62f5ff086f13", "62f57e086f13", "62f5fe086f13",
               "62f57f286f13", "62f5ff286f13", "62f57e286f13", "62f5fe286f13"):
        data = bytes.fromhex(hx)
        ins = decode(p, data)
        info = x86_vector_info(ins)
        require(info is not None and info.form == catalog.get(ins.code), hx)
        check_selection(ins, info, vector_choices)
        rebuilt = info.form.build(*ins.operands, profile=p, options=info.options)
        require(rebuilt.encode() == data and rebuilt.effects == ins.effects, hx)
        codes.add(ins.code)
    require(len(codes) == 61, len(codes))
    print("61 additional catalog forms from 182 published and 8 LLVM MC cases plus 4 controls")
    return codes


def check(args):
    index, gates = read_xed(args.archive)
    p = Profile.default(Target.X86)
    strict_bit = profile_options(Target.X86)["strict-encoding"]
    bits = profile_extensions_hi(Target.X86)
    first, hits, profiles, controls = {}, Counter(), Counter(), Counter()
    seen, changes = set(), set()
    catalog = {form.code: form for form in x86_vector_forms()}
    vector_choices = {c.code: c for c in x86_vector_candidates()}
    require(all((form.name, form.bits) == (vector_choices[key].name, vector_choices[key].bits)
                for key, form in catalog.items()), "inconsistent vector catalogs")
    checked_forms = set()
    for src, mode, data, asm in examples(args):
        ordinary = replace(p, mode=mode)
        profile = replace(ordinary, options=p.options | strict_bit)
        try:
            candidates = matches(index, mode, data)
            if not candidates:
                # The pinned files include 124 older encodings and eight
                # U=0 encodings outside these five XED groups.
                if src.startswith("avx10_2ni-32.txt:") and data[0] == 0xc4:
                    controls["VEX"] += 1
                elif src.startswith("avx10.2-copy-") and "-intel.s:" in src:
                    controls["COPY"] += 1
                elif src.startswith("avx10.2-satcvtds-") and not data[2] & 4:
                    expect_error(Status.UNSUPPORTED if mode == 32 else Status.INVALID,
                                 decode, profile, data)
                    structural = decode(ordinary, data + b"\x90")
                    diagnostic = structural.x86_diagnostics()
                    require(not structural.available and diagnostic.invalid_operand
                            and diagnostic.fault == X86Fault.INVALID_OPCODE, "reserved YMM SAE")
                    require(structural.len == structural.advance == len(data)
                            and structural.replay() == data, "structural YMM replay")
                    require(normalized(structural.format(), data) == normalized(asm, data),
                            (structural.format(), asm))
                    expect_error(Status.PROFILE, structural.encode)
                    controls["U=0"] += 1
                    continue
                else:
                    raise ValueError("unmatched input")
                check_positive(profile, ordinary, data, asm)
                continue

            require(len(candidates) == 1, candidates)
            pattern = candidates[0]
            require((mode, data) not in seen, "duplicate input")
            seen.add((mode, data))
            if data.hex() in RESERVED:
                ins = check_reserved(profile, ordinary, data, asm)
                check_operands(pattern, data, ins)
                require(pattern not in first, "reserved literal overlaps published coverage")
                first[pattern] = src, mode, data.hex()
                minimal = replace(profile, options=strict_bit, extensions=0, extensions_hi=0)
                check_profiles(pattern, gates, bits, minimal, data, ins, profiles, reserved=True)
                hits[pattern] += 1
                controls["reserved b"] += 1
                continue
            ins = check_positive(profile, ordinary, data, asm)
            check_operands(pattern, data, ins)
            info = x86_vector_info(ins)
            require(info is not None and info.form == catalog.get(ins.code), (src, ins.code))
            check_selection(ins, info, vector_choices)
            rebuilt = info.form.build(*ins.operands, profile=profile, options=info.options)
            require(rebuilt.code == ins.code and rebuilt.effects == ins.effects
                    and rebuilt.encode() == ins.encode(), (src, data.hex(), "typed catalog"))
            checked_forms.add(ins.code)
            if data.hex() in COPY:
                changes.add(data.hex())
            if src.startswith("literal/"):
                require(pattern not in first, "literal overlaps published coverage")
            if pattern not in first:
                first[pattern] = src, mode, data.hex()
                minimal = replace(profile, options=strict_bit, extensions=0, extensions_hi=0)
                check_profiles(pattern, gates, bits, minimal, data, ins, profiles)
            hits[pattern] += 1
        except (ValueError, VarchaError) as error:
            raise ValueError(f"{src} {mode}-bit {data.hex()} {asm} -> {error}") from error

    for hx in INVALID:
        data = bytes.fromhex(hx)
        require(not matches(index, 64, data), ("negative matched XED", hx))
        expect_error(Status.INVALID, decode, replace(p, mode=64, options=p.options | strict_bit),
                     data)
    require(controls == {"COPY": 44, "VEX": 80, "U=0": 8, "reserved b": 2}, controls)
    require(changes == set(COPY), changes)
    missing = [pat.source for values in index.values() for pat in values if pat not in hits]
    require(not missing, ("uncovered XED patterns", missing))
    require(len(seen) == 5934 and len(first) == 925, (len(seen), len(first)))
    require(sum(v for (_, enabled), v in profiles.items() if enabled) == 1196
            and sum(v for (_, enabled), v in profiles.items() if not enabled) == 2121, profiles)
    if args.patterns:
        with args.patterns.open("w", newline="", encoding="utf-8") as file:
            table = csv.writer(file, delimiter="\t", lineterminator="\n")
            table.writerow(["group", "isa_set", "iclass", "xed_source", "examples",
                            "first_reference", "mode", "hex"])
            for pat in sorted(first, key=lambda x: x.source):
                table.writerow([pat.group, pat.label, pat.name, pat.source, hits[pat], *first[pat]])
    print("group         published/patterns inputs literals enabled disabled")
    for group, total in GROUPS.items():
        subset = [pat for pat in hits if pat.group == group]
        literals = sum(first[pat][0].startswith("literal/") for pat in subset)
        print(f"{group:15s} {total-literals:3}/{total:<3} {sum(hits[t] for t in subset):11}"
              f" {literals:8} {profiles[group, True]:7} {profiles[group, False]:8}")
    print("925/925 XED patterns, 5920 published inputs + 14 supplemental literals,"
          " 2 of them reserved EVEX.b records")
    print(f"{len(checked_forms)} typed catalog forms verified against the selected XED groups")
    other = extra_catalog(args, catalog, vector_choices)
    require(len(catalog) == 504 and checked_forms.isdisjoint(other)
            and checked_forms | other == set(catalog), "vector catalog coverage")
    print("1196 minimal profiles, 2121 exclusions, 925 truncated and 16 malformed inputs")
    print("6058 default/strict matches including 124 older controls, 8 structural U=0 records")
    print("6 COPY corrections, 96 COMX flag overrides")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help=f"intelxed/xed {XED} source zip")
    parser.add_argument("--llvm", type=Path, required=True, help="llvm/test/MC/X86")
    parser.add_argument("--llvm-dis", type=Path, help="llvm/test/MC/Disassembler/X86")
    parser.add_argument("--binutils", type=Path, required=True, help="gas/testsuite/gas/i386")
    parser.add_argument("--patterns", type=Path, help="write per-pattern results as TSV")
    check(parser.parse_args())


if __name__ == "__main__":
    main()
