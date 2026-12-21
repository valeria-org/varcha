"""Independent AArch64 inventory. Read Arm data only at test time.

Requires a matching installed wheel, LLVM MC 21.1.0 and AARCHMRS 2026-03_rel
build 751 Instructions.json. Optionally add LLVM 23.1.5 for
newer A64 instructions. No decoder or source tables are generated.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

from varcha import Profile, Syntax, Target, VarchaError, decode, profile_extensions, profile_options

DIGEST = "d4664a2ee00f684dcedee32e30b9891bc8fd962a03ca25d2498dd307a704cbe6"
TOTALS = {"A32": (1099, 95), "T32": (1121, 224), "A64": (4349, 292)}
# Keep omissions visible. A new match also needs review before changing these.
EXPECTED = {
    "A32": Counter(matched=1099),
    "T32": Counter(matched=1120, **{"no-witness": 1}),
    "A64": Counter(matched=4291, **{"no-witness": 58}),
}
# A new match and a lost match must not cancel out in the totals.
CLASSIFICATIONS = {
    "A32": "9a585bffeb934c355a39a9f9ad67c4cb7cabecf6a00bae33cf931b918e00746f",
    "T32": "168bae34ad58daad88767e00a3ffcd355e6f9043417cbe003f0f876dae816038",
    "A64": "5dc68ed41372d5e69cfd04921c4d79c17459495dd53600ba3e9863a42e5adf3e",
}
T32_COMBINED_DIGEST = "94a99b6829cd0f66046691b0a29424b27056fff94e9b81b0a3e119ab5a29cc24"
COMBINED = Counter(matched=4349)
COMBINED_DIGEST = "e38e9b91ff8d7d4def439d144d24aa0a637a7734b244ebd98127c2f73a9a4314"
# Unlike the per-record witness test, this includes constrained and reserved inputs.
WORD_RESULTS = {
    "A32": Counter(preferred=8912, explicit=24, inactive=78, invalid=170, context=3, unsupported=55),
    "T32": Counter(preferred=9487, explicit=3, inactive=119, invalid=128, unsupported=13),
    "A64": Counter(preferred=46180, explicit=13, inactive=186),
}
WORD_DIGEST = {
    "A32": "a035b091e335950b3ec6ba423146e8d0674c301bf59e4d2bf43beba700a06187",
    "T32": "9eaa9bbefb95d2290a209fe8600530df8d9d4816ea5a1aae8dbdfaa92ec5bc98",
    "A64": "752971db2491b682ae7cd306180877bfee865b878785e2b5d5aa8f01ed9712b7",
}
TRIPLES = {"A32": "armv8.9a", "T32": "thumbv8.9a", "A64": "aarch64"}
FEATURES = "+neon,+crypto,+crc,+fullfp16,+dotprod,+bf16,+i8mm,+fp16fml,+ras"
# Fixed, distinct register numbers and nontrivial immediate or lane patterns.
SEEDS = (0xE0020420, 0xE0031842, 0xE0A569AC, 0xEFFFDEF7, 0xE0000000, 0xE15632B1,
         0xE5A59A5A, 0xEAAAA555, 0x36DB6DB6, 0x24924924, 0x92492492, 0xFFFFFFFF)


def inventory(node, family=None):
    if node["_type"] == "Instruction.Instruction":
        yield family, node
    else:
        for child in node["children"]:
            yield from inventory(child, family or child["name"])


def names(node):
    literal = node["assembly"]["symbols"][0]
    assert literal["_type"] == "Instruction.Symbols.Literal"
    head = literal["value"].lower()
    # The optional increment-after suffix is part of LLVM's spelling.
    if node["name"] in ("RFEIA_A1_AS", "SRSIA_A1_AS", "RFE_T2_AS", "SRS_T2_AS"):
        yield head + "ia"
    if node["name"].startswith(("VFMA_bf", "BFMLAL_asimd")):
        assert node["assembly"]["symbols"][1]["rule_id"] == "bt_option"
        yield head + "b"
        yield head + "t"
    else:
        yield head
    for alias in node["children"]:
        assert alias["_type"] == "Instruction.InstructionAlias"
        yield alias["assembly"]["symbols"][0]["value"].lower()


def probes(mode, node):
    """Use only the leaf's bit diagram. Feature conditions and constraints
    can still exclude any word. Require external corroboration below."""
    fixed = variable = occupied = 0
    bits = node["encoding"]["width"]
    for field in node["encoding"]["values"]:
        start = field["range"]["start"]
        width = field["range"]["width"]
        value = field["value"]["value"].strip("'")
        mask = ((1 << width) - 1) << start
        assert len(value) == width and not occupied & mask and set(value) <= set("01x")
        occupied |= mask
        fixed |= int(value.replace("x", "0"), 2) << start
        variable |= int(value.replace("1", "0").replace("x", "1"), 2) << start
    assert occupied == (1 << bits) - 1
    seen = set()
    # Half-precision VCVT needs an in-range fractional bit count.
    seeds = SEEDS
    name = node["name"]
    if name.startswith("VCVT_xs_"):
        seeds = (*seeds, 0xE0B20204)
    elif mode != "A64" and name.startswith(("SHA1", "SHA256")):
        # Even D registers and Q=1 for three-register SHA operations.
        seeds = (*seeds, 0xE0020044)
    elif name.startswith(("CPSIE_A1", "CPSID_A1")):
        # A nonempty mask, with zero mode bits for forms without M.
        seeds = (*seeds, 0xE00001C0)
    elif name == "MSR_SI_pstate":
        # Assigned PSTATE field. Avoid relying on generic MSR disassembly.
        seeds = (*seeds, 0xD500419F)
    elif name == "SUBS_PC_T5_AS":
        # Rn must be LR. Zero immediate selects ERET.
        seeds = (*seeds, 0xE00E0004)
    for seed in seeds:
        word = fixed | (seed & variable)
        data = word.to_bytes(bits // 8, "little")
        if mode == "T32" and bits == 32:
            data = data[2:] + data[:2]
        if data not in seen:
            seen.add(data)
            yield data


def matches(mode, op, allowed):
    if op in allowed:
        return True
    if mode == "A64":
        return False
    if mode == "T32" and "it" in allowed and re.fullmatch(r"it[te]{1,3}", op):
        return True
    # In AArch32 a condition and the flag-setting S may be separate symbols.
    for stem in allowed:
        if op.startswith(stem) and re.fullmatch(
                r"s?(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?", op[len(stem):]):
            return True
    return False


def spelling(s):
    return s.split()[0].lower().split(".")[0]


def oracle(mode, candidates, *, listings=None):
    # LLVM can skip unrecognized bytes, change a preferred encoding or consume
    # a shorter Thumb word. Key results by complete re-encoded bytes, never by
    # output line number. Keep Thumb IT instructions away from later samples.
    features = "+all" if mode == "A64" else FEATURES
    command = ["llvm-mc", "--disassemble", "--show-encoding",
               "--triple=" + TRIPLES[mode], "-mattr=" + features]
    inputs = []
    for data in candidates:
        inputs.append("[" + " ".join(f"0x{x:02x}" for x in data) + "]")
        if mode == "T32" and data[1] == 0xbf and len(data) == 2:
            inputs.extend(["0x00 0xbf"] * 4)
    output = subprocess.run(command, input="\n".join(inputs) + "\n", capture_output=True, text=True)
    # Bracketed probes cannot consume bytes of the following probe. LLVM
    # returns 1 for invalid groups. Exclude soft failures (warnings) too.
    warnings = re.findall(r"^<stdin>:(\d+):\d+: warning:", output.stderr, flags=re.M)
    if (output.returncode not in (0, 1) or output.returncode and not warnings
            or "not a recognized feature" in output.stderr or "error:" in output.stderr):
        raise ValueError(output.stderr[:500])
    rejected = {bytes(int(x, 16) for x in inputs[int(n)-1].strip("[]").split())
                for n in warnings}
    found = {}
    for line in output.stdout.splitlines():
        if "encoding: [" in line:
            encoded = line.split("encoding: [")[-1].split("]")[0]
            key = bytes(int(x, 16) for x in encoded.split(","))
            if key in candidates and key not in rejected:
                found.setdefault(key, set()).add(spelling(line))
                if listings is not None:
                    listings[key] = " ".join(line.split("//", 1)[0].split())
    return found


def oracle23(directory, mode, rows, samples, verified):
    """Use LLVM 23 only when LLVM MC 21 supplies no witness for a leaf.

    Disassemble separate four-byte words, then reassemble the listing with
    llc. Reject unrecognized words, warning diagnostics and byte changes.
    """
    llc, dump = directory / "llc", directory / "llvm-objdump"
    for exe in (llc, dump):
        version = subprocess.check_output([exe, "--version"], text=True)
        if "LLVM version 23.1.5" not in version:
            raise ValueError(f"{exe} must be LLVM 23.1.5")
    missing = []
    for (_, node), group in zip(rows, samples, strict=True):
        allowed = set(names(node))
        if not any(matches(mode, op, allowed) for raw in group for op in verified.get(raw, ())):
            missing.append(group)
    words = list(dict.fromkeys(raw for group in missing for raw in group))
    thumb = mode == "T32"
    assert (len(missing), len(words)) == ((1, 1) if thumb else (58, 650))

    def invoke(cmd, data):
        proc = subprocess.run(cmd, input=data, capture_output=True)
        if proc.returncode or proc.stderr:
            raise ValueError(f"{cmd[0]} returned {proc.returncode}: {proc.stderr[:500]!r}")
        return proc.stdout

    triple = "thumbv8.9a-none-eabi" if thumb else "aarch64-unknown-linux-gnu"
    flags = ["--mattr=+ras"] if thumb else ["--mattr=+all"]
    backend = [llc, "-mtriple=" + triple, *flags, "-o", "-"]

    # .inst.w and objdump both show the first T32 halfword on the left.
    def value(raw):
        assert len(raw) == 4
        return int.from_bytes(raw[2:] + raw[:2] if thumb else raw, "little")

    directive = ".inst.w" if thumb else ".inst"
    ir = "".join(f'module asm "{directive} 0x{value(w):08x}"\n' for w in words)
    obj = invoke([*backend, "-filetype=obj"], ir.encode())
    listing = invoke([dump, "-d", "-z", "--triple=" + triple, *flags, "--no-print-imm-hex", "-"], obj)
    pattern = r"^\s*([0-9a-f]+):\s+([0-9a-f]{4} ?[0-9a-f]{4})\s+(.+)$"
    lines = re.findall(pattern, listing.decode(), re.M)
    valid = {}
    for n, (raw, (addr, word, line)) in enumerate(zip(words, lines, strict=True)):
        assert int(addr, 16) == n * 4 and value(raw) == int(word.replace(" ", ""), 16)
        if line != "<unknown>":
            valid[raw] = line
    assert len(valid) == (1 if thumb else 493)
    source = "".join(f'module asm "{line}"\n' for line in valid.values())
    result = invoke([*backend, "-filetype=asm", "--show-mc-encoding"], source.encode())
    rebuilt = [s.split("encoding: [") for s in result.decode().splitlines() if "encoding: [" in s]
    for (raw, line), (op, encoded) in zip(valid.items(), rebuilt, strict=True):
        key = bytes(int(x, 16) for x in encoded.split("]")[0].split(","))
        assert raw == key and spelling(line) == spelling(op), (raw, line, key, op)
        verified.setdefault(raw, set()).add(spelling(line))


def profile(mode):
    if mode != "A64":
        p = Profile.named(Target.ARM, {"A32": "a32-crypto", "T32": "t32-crypto"}[mode])
        opts = profile_options(Target.ARM)
        extras = ("fp16", "bf16", "jscvt", "rdm", "dotprod", "i8mm", "fcma", "fhm")
        return Profile(Target.ARM, p.mode, p.options | sum(opts[key] for key in extras))
    excluded = {"big-endian", "no-fp", "no-asimd", "m-profile", "mve",
                "apple-m1-sys", "apple-amx", "dsp", "m-fp", "m-fp64"}
    bits = sum(bit for name, bit in profile_options(Target.ARM).items() if name not in excluded)
    return Profile(Target.ARM, 64, bits, extensions=sum(profile_extensions(Target.ARM).values()))


def corroborated(mode, rows, samples, verified):
    """Deduplicate only after finding a name match for at least one leaf."""
    chosen = {}
    for (_, node), group in zip(rows, samples, strict=True):
        allowed = set(names(node))
        for raw in group:
            llvm = verified.get(raw, ())
            if any(matches(mode, op, allowed) for op in llvm):
                chosen.setdefault(raw, (node["name"], llvm))
    return chosen


def compare_word(p, raw, names):
    try:
        i = decode(p, raw)
    except VarchaError as err:
        return err.status.name.lower(), ""
    if not i or i.bytes != raw or i.replay() != raw:
        return "replay", ""
    preferred = i.format(Syntax.DEFAULT)
    if not i.available:
        return "inactive", preferred
    try:
        if i.encode() != raw:
            return "encoding", preferred
    except VarchaError as err:
        return "encoding", err.status.name + " " + preferred
    if spelling(preferred) in names:
        return "preferred", preferred
    explicit = i.render(aliases=False, tokens=False).text
    if spelling(explicit) in names:
        return "explicit", explicit
    return "spelling", preferred


# MSR (immediate) assigns no PSTATE field to these op1:op2 pairs.
# LLVM uses a generic system-register spelling. The independent 1,024-way
# test in backends/arm/tests/pstate.rs covers every CRm and special alias.
UNASSIGNED_PSTATE = {
    0xd502443f, 0xd50549bf, 0xd5074eff, 0xd50642bf, 0xd5054a5f,
    0xd502455f, 0xd5034dbf, 0xd502493f, 0xd501449f, 0xd5074fff,
}


# Counts include only enabled words. One Arm record can span multiple form
# IDs. The 186 unavailable words, including ten unallocated PSTATE selectors,
# are still checked by check_words, never used as construction templates.
TYPED = {
    "integer": (1750, 159, 159), "branch": (585, 49, 51), "hint": (47, 33, 7),
    "system64": (242, 27, 28), "pauth": (454, 51, 51), "load": (1102, 115, 159),
    "atomic": (2676, 237, 237), "fpatomic": (1440, 120, 120), "ordered": (286, 27, 27),
    "rcw": (624, 64, 64), "lsui": (684, 64, 64), "mte": (292, 25, 25), "mops": (264, 132, 132),
    "scalar": (3090, 266, 266), "mixed": (405, 38, 54), "saturation": (531, 76, 243),
    "fp_conversion": (930, 87, 190), "simd": (5886, 573, 1278), "crypto": (469, 40, 40),
    "sve": (14428, 1301, 2615), "sme": (10008, 865, 1248),
}


def canonical_masks(words):
    """Ask LLVM MC for preferred encodings only where ignored rotation
    bits may be lost in a new instruction with no source bytes."""
    masks = [raw for raw, (name, _) in words.items()
             if name.endswith("_log_imm") or name in {
                 "and_z_zi_", "orr_z_zi_", "eor_z_zi_", "dupm_z_i_"}]
    assert len(masks) == 128
    source = "".join("[" + " ".join(f"0x{x:02x}" for x in raw) + "]\n" for raw in masks)
    command = ["llvm-mc", "--triple=aarch64", "-mattr=+all"]
    for flag in ("--disassemble", "--show-encoding"):
        result = subprocess.run([*command, flag], input=source, text=True,
                                capture_output=True, check=True)
        assert not result.stderr, result.stderr[:500]
        source = result.stdout
    rebuilt = [bytes(int(b, 16) for b in line.split("encoding: [")[1].split("]")[0].split(","))
               for line in source.splitlines() if "encoding: [" in line]
    changes = {a: b for a, b in zip(masks, rebuilt, strict=True) if a != b}
    assert Counter(int.from_bytes(a, "little") ^ int.from_bytes(b, "little")
                   for a, b in changes.items()) == {1 << 21: 24, 1 << 16: 12}
    return changes


# AARCHMRS identifiers distinguish consecutive (mz) and strided (mzx)
# register lists even when the mnemonic and three operands are identical.
GROUP_TRANSFER = re.compile(r"((?:ld|st)(?:nt)?1[bhdw])_(mzx?)_p_b([ri])_(2|4|2x8|4x4)")


def check_group_transfer(p, raw, match, decoded, constructed):
    import varcha as v
    name, group, mode, shape = match.groups()
    count, _, step = shape.partition("x")
    count, stride = int(count), int(step or 1)
    assert (group == "mz") == (stride == 1), match.string
    width = {"b": 8, "h": 16, "w": 32, "d": 64}[name[-1]]
    address = v.ArmSmeTransferAddress
    kind = address.INDEX if mode == "r" else address.SCALED
    f = v.arm_sme_transfer_select(name, count, stride, kind)
    assert (f.name, f.count, f.stride, f.address) == (name, count, stride, kind)
    assert (f.store, f.non_temporal, f.element_bits) == (name.startswith("st"), "nt" in name, width)
    assert f == decoded.arm_sme_transfer_form() == v.arm_sme_transfer_from_code(decoded.code)

    # Read register numbers and the two distinct address fields from
    # the corroborated word, independent of the exported operand list.
    word = int.from_bytes(raw, "little")
    first = word & (32 - count if stride == 1 else 16 | (stride - 1))
    pn = 8 + ((word >> 10) & 7)
    rn = (word >> 5) & 31
    base = 64 if rn == 31 else 32 + rn
    if mode == "r":
        index, scale, displacement = 32 + ((word >> 16) & 31), width // 8, 0
    else:
        imm = (word >> 16) & 15
        index, scale, displacement = 0, 0, count * (imm - 16 if imm >= 8 else imm)
    mem = f.memory(base, index, displacement)
    assert mem == v.Operand.mem(v.Memory(base, index, scale, displacement, width))
    built = f.build(p, first, pn, mem)
    assert built.operands == (v.arm_z(first), v.arm_p(pn), mem)
    assert built == constructed and not built.bytes and built.encode() == raw, (match.string, raw.hex())
    return f.code


ZA_ARITHMETIC = re.compile(r"([a-z0-9]+)_za(?:32)?_(zw|zz[ivw]|z8z8[ivw])_.*")
ZA_ASM = re.compile(
    r"(\w+) za\.([hsd])\[w(\d+), (\d+)(?::(\d+))?(?:, vgx([24]))?], "
    r"(\{ [^{}]+ \}|z\d+\.[bhsd])(?:, (\{ [^{}]+ \}|z\d+\.[bhsd])(?:\[(\d+)])?)?")


def za_registers(text):
    registers = re.findall(r"z(\d+)\.([bhsdq])", text)
    first, width = registers[0]
    count = 4 if " - " in text else len(registers)
    expected = [(str((int(first) + k) % 32), width) for k in range(count)]
    assert registers == (expected[::3] if " - " in text else expected), text
    return int(first), width, count


def check_array_arithmetic(p, raw, listing, decoded, constructed):
    import varcha as v
    widths = {"b": 8, "h": 16, "s": 32, "d": 64}
    hit = ZA_ASM.fullmatch(listing)
    assert hit, (raw.hex(), listing)
    name, accumulator, w, offset, end, vgx, left, right, lane = hit.groups()
    zn, source, first = za_registers(left)
    shape = v.ArmSmeArrayShape
    args = [v.arm_w(int(w)), v.Operand.imm(int(offset)), v.arm_z(zn)]
    arrangement, second = shape.UNARY, 0
    if right is not None:
        zm, suffix, second = za_registers(right)
        assert suffix == source
        args.append(v.arm_z(zm))
        arrangement = shape.GROUP if second > 1 else shape.VECTOR
        if lane is not None:
            args.append(v.Operand.imm(int(lane)))
            arrangement = shape.INDEXED
    # No decoded operands, form codes or element widths are used to select
    # the form or create its arguments. The listing comes from LLVM MC.
    key = name, widths[accumulator], widths[source], int(vgx or 0), arrangement
    f = v.arm_sme_array_select(*key)
    assert (f.name, f.za_bits, f.source_bits, f.vgx, f.shape) == key
    assert (f.slices, f.left_count, f.right_count) == (int(end or offset) - int(offset) + 1,
                                                       first, second)
    assert f.left_aligned == (first > 1 and arrangement != shape.VECTOR)
    assert (not f.lanes if lane is None else int(lane) < f.lanes)
    assembled = f.make(p, *args)
    assert assembled == constructed and not assembled.bytes and assembled.encode() == raw, listing
    assert f == decoded.arm_sme_array_form() == v.arm_sme_array_from_code(decoded.code)
    return f.code


ZA_TILE = re.compile(r"(?:add[hv]a_za_pp_z_|mova[z]?_|(?:ld|st)(?:1[bhdqw]|r)_za_).*")
ZA_SLICE = re.compile(r"za(?:(\d+)([hv]))?\.([bhsdq])\[w(\d+), (\d+)(?::(\d+))?(?:, vgx([24]))?]")


def tile_operands(listing):
    import varcha as v
    widths = {"b": 8, "h": 16, "s": 32, "d": 64, "q": 128}
    name, operands = listing.split(" ", 1)
    view = v.ArmSmeOrientation
    shape = v.ArmSmeTileShape
    predicates = [v.arm_p(int(p)) for p in re.findall(r"p(\d+)", operands)]
    if name in ("addha", "addva"):
        tile, elem = re.match(r"za(\d+)\.([sd]),", operands).groups()
        zn, source, count = za_registers(operands)
        assert count == 1 and source == elem and len(predicates) == 2
        return (name, widths[elem], view.NONE, 1, shape.ADD), [
            v.arm_sme_tile(int(tile)), *predicates, v.arm_z(zn)]
    if name.startswith(("ld", "st")):
        direction = shape.LOAD if name.startswith("ld") else shape.STORE
        base = re.search(r"\[(sp|x\d+)", operands)[1]
        rn = 64 if base == "sp" else 32 + int(base[1:])
        if name in ("ldr", "str"):
            w, off = re.match(r"za\[w(\d+), (\d+)]", operands).groups()
            scaled = re.search(r"#(\d+), mul vl", operands)
            displacement = int(scaled[1]) if scaled else 0
            assert int(off) == displacement
            return (name, 0, view.HORIZONTAL, 1, direction), [
                v.Operand.reg(v.ArmSmeRegister.ZA), v.arm_w(int(w)), v.Operand.imm(int(off)),
                v.Operand.mem(v.Memory(base=rn, displacement=displacement))]
    tile, axis, elem, w, off, end, vgx = ZA_SLICE.search(operands).groups()
    orientation = {"h": view.HORIZONTAL, "v": view.VERTICAL, None: view.NONE}[axis]
    location = [v.arm_w(int(w)), v.Operand.imm(int(off))]
    if tile is not None:
        location.insert(0, v.arm_sme_tile(int(tile)))
    bits = widths[elem]
    if name.startswith(("ld", "st")):
        idx = re.search(r"\[(?:sp|x\d+), x(\d+)", operands)
        # LLVM omits XZR when the index contributes zero.
        index = 32 + int(idx[1]) if idx else 63
        memory = v.Memory(base=rn, index=index, scale=bits // 8, width=bits)
        return (name, bits, orientation, 1, direction), [*location, *predicates, v.Operand.mem(memory)]
    zn, source, count = za_registers(operands)
    assert source == elem and count == (int(vgx) if vgx else int(end or off) - int(off) + 1)
    if operands.startswith("za"):
        return (name, bits, orientation, count, shape.TO_ZA), [*location, *predicates, v.arm_z(zn)]
    return (name, bits, orientation, count, shape.FROM_ZA), [v.arm_z(zn), *predicates, *location]


def check_tile(p, raw, listing, decoded, constructed):
    import varcha as v
    key, args = tile_operands(listing)
    f = v.arm_sme_tile_select(*key)
    assert (f.name, f.za_bits, f.orientation, f.count, f.shape) == key
    assert f == decoded.arm_sme_tile_form() == v.arm_sme_tile_from_code(decoded.code)
    item = f.make(p, *args)
    assert item == constructed and not item.bytes and item.encode() == raw, listing
    return f.code


def check_typed(p, rows, words):
    import varcha as v
    canonical = canonical_masks(words)
    families = {record["name"]: family for family, record in rows}
    branches = v.arm_branch64_forms()
    integer = v.arm_integer_forms()
    mixed = v.arm_mixed_forms()
    catalog = {}
    for family in ("fpatomic", "lsui", "rcw", "ordered", "system64", "load", "mte", "mops"):
        for code in getattr(v, f"arm_{family}_examples")():
            assert code not in catalog
            catalog[code] = family
    for code in v.arm_pauth_forms():
        catalog[code] = "pauth"

    def route(item, record):
        group = families[record]
        code = item.code
        if group in ("sve", "sme"):
            # A few SVE-space encodings use SME state.
            return "sme" if item.arm_sme_info() is not None else "sve"
        if record.endswith("_hints"):
            return "hint"
        if code in integer:
            return "integer"
        if code in branches:
            return "branch"
        if code in catalog:
            return catalog[code]
        if record.startswith("CRC32") or "_crypto" in record or record == "PMULL_asimddiff_L":
            return "crypto"
        if group == "ldst" and item.arm_atomic_info() is not None:
            return "atomic"
        if item.arm_fp_info() is not None:
            return "scalar"
        if code in mixed:
            return "mixed"
        if item.arm_saturation() is not None:
            return "saturation"
        if item.arm_fp_conversion() is not None:
            return "fp_conversion"
        assert item.arm_vector_effects() is not None, (record, item)
        return "simd"

    def construct(family, item, raw):
        code, args = item.code, item.operands
        if family in ("branch", "integer"):
            form = (integer if family == "integer" else branches)[code]
            needs_cc = form.conditional if family == "integer" else form.uses_condition
            return form.make(p, *args, condition=item.modifiers & 15 if needs_cc else None)
        if family == "scalar":
            return v.arm_fp_assemble(p, item.mnemonic, *args, condition=item.arm_fp_info().condition)
        if family == "mixed":
            return mixed[code].make(p, *args)
        if family == "hint":
            return v.arm_hint_make(p, int.from_bytes(raw, "little") >> 5 & 127)
        return getattr(v, f"arm_{family}_make")(p, code, *args)

    selections = Counter()
    policies = Counter()
    arithmetic = Counter()
    arithmetic_ids = set()
    transfer_names = {"ldr", "str", "ldur", "stur", "ldp", "stp", "ldnp", "stnp"}
    # Eligibility comes from the Arm record. A plain Z or P register number
    # does not express a vector element size, merge policy or matrix shape.
    scalable = re.compile(
        r"(?:add(?:s)?[pv]l_r_ri_|rds?vl_r_i_|zero_(?:za|zt)_i_|movprfx_z_z_|"
        r"cterm(?:eq|ne)_rr_|cnt[bhdw]_r_s_|"
        r"(?:[su]q)?(?:inc|dec)[bhdw]_(?:r_rs_(?:sx|uw|x)?|z_zs_)|"
        r"(?:and|bic|orr|orn|eor|nor|nand)s?_p_p_pp_z|sel_p_p_pp_|"
        r"brkp[ab]s?_p_p_pp_|brkns?_p_p_pp_|brk[ab]_p_p_p_|brk[ab]s_p_p_p_z|"
        r"pfalse_p_|pfirst_p_p_p_|ptest__p_p_|punpk(?:hi|lo)_p_p_|"
        r"rdffr_p_f_|rdffrs?_p_p_f_|setffr_f_|wrffr_f_p_)")

    def check_selection(family, i, j, record, raw):
        if family == "sve" and (form := v.arm_sve_arithmetic_info(i.code)) is not None:
            detail = i.arm_sve_info()
            assert (form.policy, form.element_bits) == (detail.policy, detail.element_bits[0])
            assert (form.shape == v.ArmSveArithmeticShape.IMMEDIATE) == (i.operands[3].kind == v.Kind.IMM)
            if form.tied:
                assert i.operands[0] == i.operands[2]
            code = v.arm_sve_arithmetic_select(i.mnemonic, form.element_bits, form.shape)
            assert code == i.code and v.arm_sve_make(p, code, *i.operands) == j
            arithmetic[form.shape.name] += 1
            arithmetic_ids.add(code)
        if family == "sve" and record in ("brka_p_p_p_", "brkb_p_p_p_"):
            word = int.from_bytes(raw, "little")
            name = record.split("_", 1)[0].upper()
            suffix = "MERGE" if word & 16 else "ZERO"
            kind = v.ArmSveKind[f"{name}_{suffix}"]
            assert v.arm_sve_make(p, kind.form(8), *i.operands) == j
            policies[record] += 1
        if family == "sve" and record in ("cpy_z_o_i_", "cpy_z_p_i_"):
            word = int.from_bytes(raw, "little")
            suffix = "MERGE" if word & 0x4000 else "ZERO"
            shift = "_LSL8" if word & 0x2000 else ""
            kind = v.ArmSveKind[f"CPY_IMM_{suffix}{shift}"]
            assert v.arm_sve_make(p, kind.form(8 << ((word >> 22) & 3)), *i.operands) == j
            policies[record] += 1
        if family in ("sve", "sme") and not scalable.fullmatch(record):
            # Missing arrangement or policy must never silently select a
            # fixed-width or different scalable operation with this spelling.
            try:
                chosen = v.arm_select(i.mnemonic, *i.operands, profile=p)
            except VarchaError as err:
                assert err.status.name in ("OPERAND", "UNSUPPORTED"), (record, raw.hex(), err)
            else:
                raise AssertionError(("implicit scalable form", record, raw.hex(), chosen))
            selections["explicit_scalable"] += 1
            return
        if "_asisdlsep_" in record or "_asisdlsop_" in record:
            # Structure post-index operands require the family constructor.
            try:
                v.arm_select(i.mnemonic, *i.operands, profile=p)
            except VarchaError as err:
                assert err.status.name == "OPERAND", (record, raw.hex(), err)
            else:
                raise AssertionError(("implicit post-index", record, raw.hex()))
            selections["explicit_structure"] += 1
            return
        if family == "load" or (family == "simd" and i.mnemonic in transfer_names):
            # A memory operand by itself cannot request writeback, signed
            # extension or the encoded distinction between omitted and #0.
            if i.modifiers & (1 << 8):
                selections["explicit_writeback"] += 1
                return
            if i.modifiers & (1 << 28):
                m = i.operands[-1].value
                if i.code & (1 << 15) or (m.width == 8 and i.code & (1 << 12)):
                    selections["explicit_index"] += 1
                    return
            if family == "simd":
                family = "simd_transfer"
        elif family in ("ordered", "lsui"):
            if getattr(i, f"arm_{family}_info")().writeback:
                selections["explicit_writeback"] += 1
                return
        elif family in ("pauth", "mte") and i.modifiers & (1 << 8):
            selections["explicit_writeback"] += 1
            return
        cc = None
        if family == "integer" and integer[i.code].conditional:
            cc = i.modifiers & 15
        elif family == "branch" and branches[i.code].uses_condition:
            cc = i.modifiers & 15
        elif family == "scalar":
            cc = i.arm_fp_info().condition
        ambiguity = None
        if family == "system64" and i.mnemonic == "dsb" and i.operands[0].value in (2, 6, 10, 14):
            ambiguity = "ambiguous_dsb"
        elif family == "integer" and i.code & ~0x60200000 == 0x0b000000:
            # The same fields can be an extension plus a shift or a shifted
            # register. Only the exact constructor can prove a second match.
            other = integer[i.code ^ 0x00200000]
            try:
                alt = other.make(p, *i.operands)
            except VarchaError as err:
                assert err.status.name in ("OPERAND", "RANGE"), (record, raw.hex(), err)
            else:
                assert alt.mnemonic == j.mnemonic and alt.code != j.code
                ambiguity = "ambiguous_integer"
        elif family == "simd" and i.mnemonic in ("movi", "mvni") and len(i.operands) == 3:
            if i.operands[-1].value in (8, 16) and "_asimdimm_" in record:
                # The LSL and MSL variants have the same decoded immediate.
                # A 16-bit view supports only LSL.
                if record.endswith(("_M_sm", "_L_sl")):
                    lsl = v.arm_simd_make(p, i.code & ~0xc000, *i.operands)
                    msl = v.arm_simd_make(p, i.code | 0xc000, *i.operands)
                    assert lsl.code != msl.code and j in (lsl, msl)
                    ambiguity = "ambiguous_shift"
        elif family == "sve" and i.mnemonic in ("brka", "brkb"):
            alt = v.arm_sve_make(p, i.code ^ 0x10, *i.operands)
            assert alt.mnemonic == j.mnemonic and alt.code != j.code
            ambiguity = "ambiguous_policy"
        try:
            chosen = v.arm_select(i.mnemonic, *i.operands, profile=p, condition=cc)
        except VarchaError as err:
            assert ambiguity and err.status.name == "CONTEXT", (record, raw.hex(), err)
            selections[ambiguity] += 1
            return
        assert ambiguity is None and chosen == j, (record, raw.hex(), family, chosen, j)
        selections[family] += 1

    counts = Counter()
    records = {name: set() for name in TYPED}
    ids = {name: set() for name in TYPED}
    results = Counter()
    transfer_records, transfer_codes = Counter(), set()
    array_records, array_codes = Counter(), set()
    array_words = {raw for raw, (record, _) in words.items() if ZA_ARITHMETIC.fullmatch(record)}
    tile_records, tile_codes = Counter(), set()
    tile_words = {raw for raw, (record, _) in words.items() if ZA_TILE.fullmatch(record)}
    listings = {}
    oracle("A64", array_words | tile_words, listings=listings)
    assert listings.keys() == array_words | tile_words
    for raw, (record, _) in words.items():
        if int.from_bytes(raw, "little") in UNASSIGNED_PSTATE:
            continue
        i = decode(p, raw)
        if not i.available:
            try:
                i.exact()
            except VarchaError as err:
                assert err.status.name == "PROFILE", (record, raw.hex(), err)
            else:
                raise AssertionError(("inactive detached form", record, raw.hex()))
            continue
        name = route(i, record)
        counts[name] += 1
        records[name].add(record)
        ids[name].add(i.code)
        j = construct(name, i, raw)
        check_selection(name, i, j, record, raw)
        if transfer := GROUP_TRANSFER.fullmatch(record):
            transfer_codes.add(check_group_transfer(p, raw, transfer, i, j))
            transfer_records[record] += 1
        if raw in array_words:
            array_codes.add(check_array_arithmetic(p, raw, listings[raw], i, j))
            array_records[record] += 1
        if raw in tile_words:
            tile_codes.add(check_tile(p, raw, listings[raw], i, j))
            tile_records[record] += 1
        ref = canonical.get(raw, raw)
        assert j.available and not j.bytes and j.encode() == ref, (record, raw.hex(), name)
        detached = i.exact()
        assert not detached.bytes and detached.encode() == ref, (record, raw.hex(), name)
        assert detached.format() == i.format(), (record, raw.hex(), name)
        assert (i.code, i.operands, i.modifiers, i.effects, i.flow, i.mnemonic) == (
            j.code, j.operands, j.modifiers, j.effects, j.flow, j.mnemonic), (record, raw.hex(), name)
        results["canonical" if ref != raw else "exact"] += 1
    transfer_total = sum(transfer_records.values()), len(transfer_records), len(transfer_codes)
    assert transfer_total == (1536, 128, 128), transfer_total
    assert transfer_codes == v.arm_sme_transfer_forms().keys()
    print("A64 grouped transfer SDK (words, records, form IDs)", transfer_total)
    array_total = sum(array_records.values()), len(array_records), len(array_codes)
    assert array_total == (3258, 276, 328), array_total
    assert array_codes == v.arm_sme_array_forms().keys()
    print("A64 ZA arithmetic SDK (words, records, form IDs)", array_total)
    tile_total = sum(tile_records.values()), len(tile_records), len(tile_codes)
    assert tile_total == (722, 61, 110), tile_total
    assert tile_codes == v.arm_sme_tile_forms().keys()
    print("A64 ZA tile SDK (words, records, form IDs)", tile_total)
    totals = {k: (n, len(records[k]), len(ids[k])) for k, n in counts.items()}
    for name, (n, leaves, forms) in sorted(totals.items()):
        print(f"  {name} {n} words, {leaves} records, {forms} form IDs checked")
    assert totals == TYPED, totals
    print("A64 predicated SVE arithmetic", dict(arithmetic), len(arithmetic_ids), "form IDs")
    assert arithmetic == Counter(TIED=748, WIDE=27, IMMEDIATE=81, MULTIPLY=48, INDEPENDENT=19)
    assert len(arithmetic_ids) == 291
    print("A64 explicit policies", dict(policies))
    assert policies == Counter(cpy_z_o_i_=12, cpy_z_p_i_=12,
                               brka_p_p_p_=12, brkb_p_p_p_=12), policies
    print("A64 named forms", dict(selections))
    assert selections == Counter(
        atomic=2676, fpatomic=1440, load=746, rcw=624, lsui=612, simd_transfer=442,
        ordered=220, crypto=469, pauth=436, mops=264, system64=235, hint=47, mte=180,
        branch=585, integer=1722, scalar=3090, mixed=405, saturation=531,
        fp_conversion=930, simd=3926, sve=1194, sme=49,
        ambiguous_dsb=7, ambiguous_integer=28, ambiguous_shift=34, ambiguous_policy=24,
        explicit_writeback=942, explicit_structure=1088, explicit_index=78,
        explicit_scalable=23169), selections
    assert sum(selections.values()) == sum(counts.values())
    print("A64 typed SDK", dict(results))
    assert results == Counter(exact=46157, canonical=36)


def check_words(mode, p, rows, samples, verified, diagnostics, typed=False):
    unsupported = set()
    counts = Counter()
    digest = hashlib.sha256()
    words = corroborated(mode, rows, samples, verified)
    for raw, (node, llvm) in words.items():
        result, shown = compare_word(p, raw, llvm)
        if mode == "A64" and result == "unsupported":
            assert node == "MSR_SI_pstate" and llvm == {"msr"}, (node, raw.hex(), llvm)
            unsupported.add(int.from_bytes(raw, "little"))
        counts[result] += 1
        digest.update(f"{raw.hex()} {result}\n".encode())
        if diagnostics and result not in ("preferred", "explicit"):
            print(mode, node, raw.hex(), result, ",".join(sorted(llvm)), shown, sep="\t")
    print(mode, len(words), "distinct corroborated words,", dict(sorted(counts.items())))
    print(mode, "word digest", digest.hexdigest())
    if mode == "A64":
        # The unallocated PSTATE selectors now decode as unavailable records.
        assert not unsupported, unsupported
    assert counts == WORD_RESULTS[mode], (mode, counts, WORD_RESULTS[mode])
    assert digest.hexdigest() == WORD_DIGEST[mode], (mode, digest.hexdigest())
    if typed:
        check_typed(p, rows, words)


def check(tree, details, llvm23=None, all_words=False, typed=False):
    mode = tree["name"]
    p = profile(mode)
    rows = list(inventory(tree))
    assert len({node["name"] for _, node in rows}) == len(rows)
    aliases = sum(len(node["children"]) for _, node in rows)
    assert (len(rows), aliases) == TOTALS[mode]
    samples = [list(probes(mode, node)) for _, node in rows]
    candidates = dict.fromkeys(b for group in samples for b in group)
    verified = oracle(mode, candidates)
    if llvm23:
        assert mode in ("A64", "T32")
        oracle23(llvm23, mode, rows, samples, verified)
    if all_words:
        check_words(mode, p, rows, samples, verified, details, typed)
    counts, families = Counter(), {}
    outcomes_hash = hashlib.sha256()
    for (family, node), group in zip(rows, samples, strict=True):
        allowed = set(names(node))
        result = "no-witness"
        witness = ""
        for raw in group:
            llvm = verified.get(raw, set())
            if not any(matches(mode, op, allowed) for op in llvm):
                continue
            description = raw.hex() + " " + ",".join(sorted(llvm))
            try:
                i = decode(p, raw)
            except VarchaError as err:
                if result == "no-witness":
                    result, witness = "miss", description + " " + err.status.name
                continue
            if not i or not i.available or i.replay() != raw:
                if result in ("no-witness", "miss"):
                    result, witness = "inactive", description
                continue
            shown = spelling(i.format(Syntax.DEFAULT))
            if shown not in llvm and node["name"] in ("ADR_A1", "ADR_A2"):
                # The Arm-preferred ADR alias can correspond to LLVM's
                # explicit ADD/SUB spelling. Check the actual printer.
                shown = spelling(i.render(aliases=False, tokens=False).text)
            if shown not in llvm:
                if result != "encoding":
                    result, witness = "spelling", description + " " + shown
                continue
            try:
                identical = i.encode() == raw
            except VarchaError:
                identical = False
            if not identical:
                result, witness = "encoding", description + " " + shown
                continue
            result, witness = "matched", description
            break
        outcomes_hash.update(f"{node['name']} {result}\n".encode())
        counts[result] += 1
        families.setdefault(family, Counter())[result] += 1
        if details:
            print(mode, family, node["name"], result, witness, sep="\t")
    print(mode, len(rows), "instruction records,", aliases, "aliases,", len(candidates),
          "distinct probes,", dict(sorted(counts.items())))
    for family, outcomes in sorted(families.items()):
        print(f"  {family} {outcomes['matched']}/{sum(outcomes.values())}")
    return mode, counts, outcomes_hash.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instructions", type=Path)
    parser.add_argument("--details", action="store_true")
    parser.add_argument("--llvm23-bin", type=Path, help="directory with LLVM 23.1.5 llc and llvm-objdump")
    parser.add_argument("--all-words", action="store_true",
                        help="also check all corroborated words with the combined oracles")
    parser.add_argument("--typed", action="store_true",
                        help="also check byte-free SDK construction for enabled A64 words")
    args = parser.parse_args()
    if args.typed and not args.all_words:
        parser.error("--typed needs --all-words")
    if args.all_words and not args.llvm23_bin:
        parser.error("--all-words needs --llvm23-bin for the combined comparison")
    if not __debug__:
        raise SystemExit("Run without -O to enable comparisons")
    raw = args.instructions.read_bytes()
    if hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != DIGEST:
        raise ValueError("use AARCHMRS 2026-03_rel build 751 Instructions.json")
    db = json.loads(raw)
    if "LLVM version 21.1.0" not in subprocess.check_output(["llvm-mc", "--version"], text=True):
        raise ValueError("the witness comparison requires LLVM MC 21.1.0")
    assert sorted(tree["name"] for tree in db["instructions"]) == sorted(TOTALS)
    for tree in db["instructions"]:
        extra = args.llvm23_bin if tree["name"] in ("A64", "T32") else None
        mode, counts, digest = check(
            tree, args.details and not extra,
            all_words=args.all_words and not extra,
            typed=args.typed and tree["name"] == "A64" and not extra,
        )
        assert counts == EXPECTED[mode], (mode, counts, EXPECTED[mode])
        assert digest == CLASSIFICATIONS[mode], (mode, digest, CLASSIFICATIONS[mode])
        if extra:
            print(f"Supplementing {mode} with LLVM 23.1.5 for {counts['no-witness']} record(s)")
            _, counts, digest = check(
                tree, args.details, extra.resolve(strict=True),
                args.all_words, args.typed and mode == "A64",
            )
            want = Counter(matched=1121) if mode == "T32" else COMBINED
            sha = T32_COMBINED_DIGEST if mode == "T32" else COMBINED_DIGEST
            assert counts == want, (mode, counts, want)
            assert digest == sha, (mode, digest, sha)


if __name__ == "__main__":
    main()
