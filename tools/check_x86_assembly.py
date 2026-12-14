"""Check memory and PUSH widths, GPR spellings and EVEX listings in independent assemblers. No linking or execution."""
import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import varcha as v


def rows(source):
    raw = source.read_bytes().replace(b"\r\n", b"\n")
    if sha256(raw).hexdigest() != "10829b7955d15de5c6654729205062c64cb56b17da8e2a206a3dab632ed18fad":
        raise ValueError("expected the pinned iced Formatter/InstructionInfos64.txt")
    for line in raw.decode("utf-8-sig").splitlines():
        fields = line.strip().split(",")
        if len(fields) == 2 and fields[1].strip().startswith("EVEX_"):
            data = bytes.fromhex(fields[0])
            ins = v.decode(v.Target.X86, data)
            if ins is None or ins.replay() != data:
                raise ValueError(line)
            yield data, ins


def llvm(items, root, style):
    source = "".join(f"L{i}: {text}\n" for i, text in enumerate(items))
    run = subprocess.run(["llvm-mc", "--triple=x86_64", "-x86-asm-syntax=" + style, "--show-encoding"],
                         input=source, cwd=root, text=True, capture_output=True)
    results = [None] * len(items)
    for line in run.stdout.splitlines():
        if line.startswith("L"):
            index = int(line[1:-1])
        if "# encoding: [" in line:
            data = line.split("# encoding: [")[-1].split("]")[0]
            results[index] = (results[index] or b"") + bytes(int(x, 16) for x in data.split(","))
    if run.returncode not in (0, 1) or bool(run.returncode) != (None in results):
        raise ValueError(run.stderr[:500])
    return results


def masm(items, root, ml64):
    # Parse the listing's instruction offsets and read only the first COFF section.
    path = root / "test.asm"
    path.write_text(".code\n" + "\n".join(items) + "\nEND\n", encoding="ascii")
    run = subprocess.run([ml64, "/nologo", "/c", "/Fotest.obj", "/Fltest.lst", path.name],
                         cwd=root, text=True, capture_output=True, errors="replace")
    if run.returncode:
        # Keep the unsuccessful rows and reassemble the other rows in isolation.
        message = run.stdout + run.stderr
        errors = {int(n) - 2 for n in re.findall(r"test\.asm\((\d+)\) : error", message)}
        if not errors or min(errors) < 0 or max(errors) >= len(items):
            raise ValueError(message[:500])
        result = [None] * len(items)
        keep = [i for i in range(len(items)) if i not in errors]
        if keep:
            records = masm([items[i] for i in keep], root, ml64)
            for i, record in zip(keep, records, strict=True):
                result[i] = record
        return result
    obj = path.with_suffix(".obj").read_bytes()
    size, offset = struct.unpack_from("<II", obj, 36)
    section = obj[offset:offset + size]
    listing = path.with_suffix(".lst").read_text(encoding="ascii", errors="replace")
    starts = [int(q, 16) for q in re.findall(r"^ ([0-9A-F]{8})  [0-9A-F]{2}[ |]", listing, flags=re.M)]
    if (len(starts) != len(items) or starts[0] or len(section) != size or obj[20:25] != b".text"
            or any(a >= b for a, b in zip(starts, starts[1:] + [size]))):
        raise ValueError("unexpected ML64 listing or object layout")
    return [section[a:b] for a, b in zip(starts, starts[1:] + [size])]


def listing(raw, i, syntax, *, aliases=True):
    """Only allow plain instruction text and one verified MASM byte directive."""
    text = i.format(syntax) if aliases else i.render(syntax, aliases=False).text
    if syntax == v.Syntax.MASM and text.startswith("db "):
        prefix = "db " + ", ".join(f"0{b:02x}h" for b in raw) + " ; "
        if not text.startswith(prefix):
            raise ValueError(("stale directive", raw, text))
        body = text[len(prefix):]
    else:
        body = text
    if (not re.fullmatch(r"[a-zA-Z0-9 *+,%$(){}\[\]-]{1,200}", body)
            or text != body and not body.startswith(i.mnemonic + " ")):
        raise ValueError(text)
    return text, body


def gnu(items, root, assembler, syntax, mode=64):
    # Read each listing line separately so compensating instruction lengths
    # cannot count as a match. Avoid platform-dependent ELF/COFF headers.
    # Keep COFF section padding on its own final row.
    directive = ".intel_syntax noprefix" if syntax == v.Syntax.INTEL else ".att_syntax"
    source = directive + f"\n.code{mode}\n" + "\n".join(items) + "\n.byte 0\n"
    run = subprocess.run([assembler, "--64", "-al", "--listing-lhs-width=16", "-o", "pf.o", "-"],
                         input=source, cwd=root, text=True, capture_output=True, check=True)
    result = []
    for line in run.stdout.splitlines():
        match = re.match(r"^ *(\d+) +([0-9A-Fa-f]+) +([0-9A-Fa-f ]+)\t", line)
        if match:
            if int(match[1]) != len(result) + 3:
                raise ValueError(line)
            result.append(bytes.fromhex(match[3]))
    if len(result) != len(items) + 1 or not result[-1].startswith(b"\x00"):
        raise ValueError("incomplete GNU as listing")
    return result[:-1]


def check_prefetch(samples, items, outputs, force, root, gnu_as, ml64):
    """LLVM's Intel parser expects a mask in a position it cannot parse."""
    required = {f"v{op}pf{hint}{ext}" for op in ("gather", "scatter")
                for hint in (0, 1) for ext in ("dps", "dpd", "qps", "qpd")}
    rejected = [n for n, data in enumerate(outputs) if data is None]
    if len(rejected) != 16 or {samples[n][1].mnemonic for n in rejected} != required:
        raise ValueError("unexpected LLVM Intel rejections")
    expected = [samples[n][0] for n in rejected]
    intel = [listing(*samples[n], v.Syntax.INTEL)[1] for n in rejected]
    prefix = "{evex} " if force else ""
    # Assemble the complete Intel input with only these 16 rows switched
    # to AT&T syntax. Check that the directive cannot affect any neighbor.
    mixed = items.copy()
    goal = outputs.copy()
    for n in rejected:
        att = listing(*samples[n], v.Syntax.GAS)[1]
        mixed[n] = ".att_syntax\n" + prefix + att + "\n.intel_syntax noprefix"
        goal[n] = samples[n][0]
    if llvm(mixed, root, "intel") != goal:
        raise ValueError("LLVM Intel + AT&T prefetch fallback changed bytes")
    checked = ["LLVM AT&T inside Intel"]
    if gnu_as:
        if gnu([prefix + s for s in intel], root, gnu_as.resolve(strict=True), v.Syntax.INTEL) != expected:
            raise ValueError("GNU as rejected or changed the Intel spelling")
        checked.append("GNU as Intel")
    if ml64:
        # These particular Intel lines contain no 0x constants.
        if masm([("evex " if force else "") + s for s in intel], root, ml64.resolve(strict=True)) != expected:
            raise ValueError("ML64 rejected or changed the Intel spelling")
        checked.append("ML64 Intel")
    print(f"AVX512PF force={force} exact=16 each via {', '.join(checked)}")


def check_disp8(root, ml64):
    """All disp8 controls and disp32 values near ML64's compression limits."""
    data = []
    for ll, scale in ((8, 8), (40, 16), (72, 32)):
        data.extend(bytes((0x62, 0xf5, 0x7d, ll, 0x1d, 0x50, d)) for d in range(256))
        for d in (-129*scale, -128*scale, -scale, -1, 0, 1, scale, 127*scale, 128*scale):
            data.append(bytes((0x62, 0xf5, 0x7d, ll | 0x83, 0x1d, 0x90)) + struct.pack("<i", d))
    decoded = [v.decode(v.Target.X86, raw) for raw in data]
    lines, bodies = zip(*(listing(raw, i, v.Syntax.MASM) for raw, i in zip(data, decoded)), strict=True)
    safe = masm(lines, root, ml64)
    bare = masm(bodies, root, ml64)
    guarded = 0
    for raw, i, line, after, before in zip(data, decoded, lines, safe, bare, strict=True):
        fixed = v.decode(v.Target.X86, after)
        if (fixed.replay(), fixed.mnemonic, fixed.operands, fixed.modifiers) != (
                after, i.mnemonic, i.operands, i.modifiers):
            raise ValueError(("ML64 address changed", raw, after))
        if line.startswith("db "):
            guarded += 1
            wrong = v.decode(v.Target.X86, before)
            if after != raw or wrong.operands[1].value.displacement != 2 * i.operands[1].value.displacement:
                raise ValueError(("unexpected compression policy", raw, before, after))
        elif before != after:
            raise ValueError(("unstable assembly", raw))
    if guarded != 393:
        raise ValueError(("unexpected protected displacements", guarded))
    print(f"ML64 VCVTPS2PHX displacement checks={len(lines)} protected={guarded}")


def check_masm_alternatives(alternatives, force, root, ml64):
    # Confirm that every directive addresses a specific rejection or a
    # documented change, separately from the checked formatted byte stream.
    if len(alternatives) != 65:
        raise ValueError(("unexpected DB count", len(alternatives)))
    exact = [listing(raw, i, v.Syntax.MASM, aliases=False)[0] for raw, i, _ in alternatives]
    if masm(exact, root, ml64) != [raw for raw, _, _ in alternatives]:
        raise ValueError("ML64 no_aliases DB stream changed bytes")
    raw_lines = [("evex " if force else "") + body for raw, i, body in alternatives]
    bare = masm(raw_lines, root, ml64)
    rejected = displacement = mnemonic = narrowed = 0
    for (raw, i, _), data in zip(alternatives, bare, strict=True):
        if data is None:
            rejected += 1
            continue
        if i.mnemonic == "vcvtps2phx" and data == raw[:-1] + b"\x02" and raw[-1] == 1:
            displacement += 1
        elif i.mnemonic == "vcvtusi2sh" and data == raw[:1] + b"\xf1" + raw[2:] and raw[1] == 0xf5:
            mnemonic += 1
        elif i.mnemonic in ("vpextrw", "vpextrb"):
            after = v.decode(v.Target.X86, data)
            if (after and after.replay() == data and after.mnemonic == i.mnemonic
                    and i.operands[0].value == after.operands[0].value + 32
                    and i.operands[1:] == after.operands[1:]):
                narrowed += 1
                continue
            raise ValueError((raw, data))
        else:
            raise ValueError(("revisit MASM policy", raw, data))
    if (rejected, displacement, mnemonic, narrowed) != (57, 3, 2, 3):
        raise ValueError((rejected, displacement, mnemonic, narrowed))
    print(f"ML64 force={force} no_aliases protected=65 rejected=57 displacement=3 mnemonic=2 narrower=3")


# Only these eight W=1 GPR operands in the pinned sample have a WIG alias.
# Value is the architectural operand slot, independent of printing order.
WIG = {
    "62f1cd08c4d3a5": 2, "62f1fd08c5d3a5": 0, "62f3fd0814d3a5": 0, "62f3fd0815d3a5": 0,
    "62f3fd0817d3a5": 0, "62f3cd0820d3a5": 2, "62f5fd086ed3": 1, "62f5fd087ed3": 0,
}


def check_operation(raw, i, data):
    j = v.decode(v.Target.X86, data)
    if (j is None or j.replay() != data or j.mnemonic != i.mnemonic or j.flow != i.flow
            or j.available != i.available or j.effects != i.effects):
        raise ValueError(("changed operation", raw, data))
    # A shorter VEX prefix removes only EVEX (bit 3 in decoded modifiers).
    expected = i.modifiers & ~8 if data[0] in (0xc4, 0xc5) else i.modifiers
    if j.modifiers != expected:
        raise ValueError(("changed decorators", raw, data))
    expected_ops = list(i.operands)
    actual = j.x86_usage()
    if (slot := WIG.get(raw.hex())) is not None:
        full = i.operands[slot]
        if full.kind != v.Kind.REG or not 97 <= full.value <= 128:
            raise ValueError(("expected r64", raw))
        narrow = v.x86_gpr(full.value - 97, 32)
        expected_ops[slot] = narrow
        if slot == 0:
            # EDX/EBX writes implicitly clear the high half in long mode.
            # Preserve the exact slot and check the reported extension target.
            writes = [u for u in actual.uses if u.slot == slot and u.access == v.X86Access.WRITE]
            if len(writes) != 1 or writes[0].location != narrow or writes[0].zero_extends_to != full.value:
                raise ValueError(("changed GPR write", raw, data))
            wide = replace(writes[0], location=full, zero_extends_to=None)
            actual = replace(actual, uses=tuple(wide if u == writes[0] else u for u in actual.uses))
    if tuple(expected_ops) != j.operands or actual != i.x86_usage():
        raise ValueError(("changed operands or dependencies", raw, data))
    return j


def difference(raw, data, name):
    if data[0] in (0xc4, 0xc5):
        return "vex"
    if data[0] != 0x62:
        raise ValueError(("unexpected prefix", raw, data))
    if raw[4:] == data[4:]:
        delta = int.from_bytes(raw[:4], "big") ^ int.from_bytes(data[:4], "big")
        if delta in (0x40, 0x60):
            return "ll"
        if delta == 0x8000:
            return "w"
    if len(data) == len(raw) + 3 and raw[5] >> 6 == 1 and data[5] >> 6 == 2:
        return "disp32"
    if len(raw) == len(data) and raw[5] >= 0xc0 and data[5] >= 0xc0:
        if name.startswith("vmov") or name == "vpextrw":
            return "reg"
    if name == "vmovq" and raw[5] < 0xc0 and data[5] < 0xc0:
        return "mem"
    raise ValueError(("unclassified encoding", raw, data))


def compare(samples, syntax, listings, outputs, force, tool):
    counts = Counter()
    for (raw, i), text, data in zip(samples, listings, outputs, strict=True):
        if raw == data:
            counts["exact"] += 1
        elif text.startswith("db "):
            raise ValueError(("MASM directive changed bytes", raw, text, data))
        elif data is None:
            counts["rejected"] += 1
        else:
            j = check_operation(raw, i, data)
            if j.format(syntax) != text:
                raise ValueError(("changed listing", raw, data, text, j.format(syntax)))
            counts[difference(raw, data, i.mnemonic)] += 1
    expected = Counter(ll=33, w=14, reg=36, mem=2) if force else Counter(vex=275, ll=33, w=4, reg=23)
    if tool == "ML64":
        expected["disp32"] = 50 if force else 42
    if tool == "LLVM" and syntax == v.Syntax.INTEL:
        expected["rejected"] = 16
    expected["exact"] = len(samples) - sum(expected.values())
    if counts != expected:
        raise ValueError((tool, syntax.name, force, counts))
    changed = len(samples) - counts["exact"] - counts["rejected"]
    print(f"{tool} {syntax.name} force={force} exact={counts['exact']} different={changed} "
          f"rejected={counts['rejected']} relisted_differently=0")


def check_gnu(samples, syntax, listings, items, force, root, assembler):
    if force and syntax == v.Syntax.GAS:
        # GNU as 2.47 rejects a leading {evex} with a decorator as the
        # first AT&T operand. SAE and embedded rounding already imply EVEX.
        adjusted = [s.removeprefix("{evex} ") if re.match(r"^\{evex\} \w+ \{", s) else s
                    for s in items]
        if sum(a != b for a, b in zip(items, adjusted)) != 187:
            raise ValueError("unexpected AT&T leading decorator count")
        items = adjusted
    outputs = gnu(items, root, assembler.resolve(strict=True), syntax)
    compare(samples, syntax, listings, outputs, force, "GNU as")


def gas_memory_cases(mode):
    # Each tuple is (input, expected LLVM output). GNU as must match every
    # input byte. Use GNU as for legacy addr32/addr16 on absolute addresses
    # because LLVM 21 rejects the former and pads the latter to four bytes.
    widths = (b"", b"\x66", b"\x48") if mode == 64 else (b"", b"\x66")
    for prefix in widths:
        for field in (0x20, 0x28, 0x30, 0x38):
            for imm in range(256):
                raw = prefix + bytes((0x0f, 0xba, field, imm))
                yield raw, raw
        if mode != 64:
            for field in (0, 8, 16, 24):
                raw = prefix + bytes((0x0f, 1, field))
                yield raw, raw
    # A0..A3, both directions, data width and address width independent.
    for override in (False, True):
        size = {16: 4, 32: 2, 64: 4}[mode] if override else mode // 8
        address = bytes.fromhex("34125aa59abcdef0")[:size]
        addr = b"\x67" if override else b""
        for op in range(0xa0, 0xa4):
            for prefix in (widths if op & 1 else (b"",)):
                raw = addr + prefix + bytes([op]) + address
                expected = raw
                if override:
                    # In 64-bit mode LLVM uses a 32-bit absolute SIB form.
                    reg_op = (0x8a, 0x8b, 0x88, 0x89)[op - 0xa0]
                    expected = addr + prefix + bytes([reg_op, 4, 0x25]) + address if mode == 64 else None
                yield raw, expected
    # Indirect branches to absolute memory and VSIB without a GPR base.
    branches = {
        16: ("67ff1534125aa5", "67ff2534125aa5"),
        32: ("67ff163412", "67ff263412"),
        64: ("67ff142534125aa5", "67ff242534125aa5"),
    }
    for text in branches[mode]:
        raw = bytes.fromhex(text)
        yield raw, raw if mode == 64 else None
    if mode != 32:
        for text in ("67c4e27190149d34120000", "6762f27d4990149d34120000", "6762f27d09a034cd00000000"):
            raw = bytes.fromhex(text)
            yield raw, raw if mode == 64 else None


def check_gas_memory(gnu_as):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for mode in (16, 32, 64):
            profile = replace(v.Profile.default(v.Target.X86), mode=mode)
            cases = list(gas_memory_cases(mode))
            lines = []
            for raw, _ in cases:
                ins = v.decode(profile, raw)
                if ins is None or ins.replay() != raw:
                    raise ValueError(("changed memory input", mode, raw))
                lines.append(listing(raw, ins, v.Syntax.GAS)[0])
            if len(set(lines)) != len(lines):
                raise ValueError(("ambiguous GAS memory width", mode))
            llvm_lines = [f".code{mode}\n{line}" for line, (_, expected) in zip(lines, cases, strict=True)
                          if expected is not None]
            counts = {16: (2073, 2062), 32: (2070, 2062), 64: (3093, 3093)}
            if (len(lines), len(llvm_lines)) != counts[mode]:
                raise ValueError(("memory width coverage", mode, len(lines), len(llvm_lines)))
            llvm_output = llvm(llvm_lines, root, "att")
            expected = [data for _, data in cases if data is not None]
            for line, want, actual in zip(llvm_lines, expected, llvm_output, strict=True):
                if want != actual:
                    raise ValueError(("LLVM memory width", mode, line, want, actual))
            if gnu_as:
                gas = gnu(lines, root, gnu_as.resolve(strict=True), v.Syntax.GAS, mode)
                for line, (raw, _), actual in zip(lines, cases, gas, strict=True):
                    if raw != actual:
                        raise ValueError(("GNU memory width", mode, line, raw, actual))
            print(f"GAS memory widths {mode} bits, {len(lines)} listings, {len(llvm_lines)} LLVM checks")


def check_push(gnu_as, ml64):
    """Distinguish stack width from the size of the encoded immediate."""
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for mode in (16, 32, 64):
            profile = replace(v.Profile.default(v.Target.X86), mode=mode)
            expected = []
            for prefix in (b"", b"\x66"):
                size = 2 if (mode == 16) != bool(prefix) else 4
                expected.extend(prefix + bytes((0x6a, imm)) for imm in range(256))
                for imm in (128, 255, 0x1234, 0x7fff, 0xa55a, -129):
                    full = imm.to_bytes(size, "little", signed=imm < 0)
                    expected.append(prefix + b"\x68" + full)
            seen = set()
            samples = [(raw, v.decode(profile, raw)) for raw in expected]
            for syntax in (v.Syntax.INTEL, v.Syntax.GAS, v.Syntax.MASM, v.Syntax.NASM, v.Syntax.FAST):
                text = [listing(raw, i, syntax)[0] for raw, i in samples]
                for line in text:
                    if (syntax, line) in seen:
                        raise ValueError(("ambiguous PUSH", mode, syntax, line))
                    seen.add((syntax, line))
                outputs = {}
                if syntax == v.Syntax.GAS:
                    outputs["LLVM"] = llvm([f".code{mode}\n{line}" for line in text], root, "att")
                if gnu_as and syntax in (v.Syntax.INTEL, v.Syntax.GAS):
                    outputs["GNU"] = gnu(text, root, gnu_as.resolve(strict=True), syntax, mode)
                if ml64 and syntax == v.Syntax.MASM and mode == 64:
                    outputs["ML64"] = masm(text, root, ml64.resolve(strict=True))
                for tool, encoded in outputs.items():
                    for line, want, actual in zip(text, expected, encoded, strict=True):
                        if actual != want:
                            raise ValueError(("PUSH", tool, mode, syntax, line, want, actual))
            print(f"PUSH {mode} bits, {len(expected)} examples, {len(seen)} distinct listings")


def check_gpr_spellings(gnu_as):
    # Static XED witnesses. LLVM rejects ARPL with r32. GNU as rejects
    # 64-bit WAITPKG spellings. Both accept the architectural register.
    cases = {
        16: [("666318", "6318"), ("6663ce", "63ce")],
        32: [("6318", "6318"), ("63ce", "63ce")],
        64: [("66480faef5", "660faef5"), ("f2480faef5", "f20faef5"),
             ("480f50cd", "0f50cd"), ("480fd7cd", "0fd7cd")],
    }
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for mode, pairs in cases.items():
            samples = []
            expected = []
            for h, canonical in pairs:
                raw = bytes.fromhex(h)
                i = v.decode(replace(v.Profile.default(v.Target.X86), mode=mode), raw)
                if i.replay() != raw or i.encode() != raw:
                    raise ValueError(("changed GPR input", h))
                samples.append((raw, i))
                expected.append(bytes.fromhex(canonical))
            for syntax, style in ((v.Syntax.INTEL, "intel"), (v.Syntax.GAS, "att")):
                items = [listing(raw, i, syntax)[0] for raw, i in samples]
                if llvm([f".code{mode}\n{s}" for s in items], root, style) != expected:
                    raise ValueError(("LLVM register spelling", mode, items))
                if gnu_as and gnu(items, root, gnu_as.resolve(strict=True), syntax, mode) != expected:
                    raise ValueError(("GNU register spelling", mode, items))
    print("GPR width controls: 8 Intel and AT&T pairs in 16, 32 and 64 bits")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--ml64", type=Path)
    parser.add_argument("--gnu-as", type=Path, help="verify all Intel and AT&T lines with GNU as")
    parser.add_argument("--details", action="store_true")
    args = parser.parse_args()
    samples = list(rows(args.fixture))
    if len(samples) != 4363:
        raise ValueError(len(samples))
    check_gpr_spellings(args.gnu_as)
    check_gas_memory(args.gnu_as)
    check_push(args.gnu_as, args.ml64)
    if args.ml64:
        with tempfile.TemporaryDirectory() as work:
            check_disp8(Path(work), args.ml64.resolve(strict=True))
    for syntax in (v.Syntax.GAS, v.Syntax.INTEL, v.Syntax.MASM, v.Syntax.NASM, v.Syntax.FAST):
        seen = {}
        listings = []
        alternatives = []
        for raw, i in samples:
            text, body = listing(raw, i, syntax)
            if body != text:
                alternatives.append((raw, i, body))
            length = raw[3] >> 5 & 3
            if seen.setdefault(body, length) != length:
                raise ValueError(("indistinguishable vector lengths", body))
            listings.append(text)
        if syntax == v.Syntax.MASM:
            if len(alternatives) != 57:
                raise ValueError(("unexpected DB count", len(alternatives)))
            for raw, i in samples:
                if raw.hex() in WIG:
                    exact, comment = listing(raw, i, syntax, aliases=False)
                    if exact == comment or i.format(syntax).startswith("db "):
                        raise ValueError(("expected W=1 directive only with no_aliases", raw))
                    alternatives.append((raw, i, comment))
        if syntax in (v.Syntax.NASM, v.Syntax.FAST) or (syntax == v.Syntax.MASM and not args.ml64):
            continue
        for force in (False, True):
            prefix = "evex " if syntax == v.Syntax.MASM else "{evex} "
            items = [prefix + s if force and not s.startswith((prefix, "db ")) else s for s in listings]
            with tempfile.TemporaryDirectory() as work:
                if syntax == v.Syntax.MASM:
                    outputs = masm(items, Path(work), args.ml64.resolve(strict=True))
                    check_masm_alternatives(alternatives, force, Path(work), args.ml64.resolve(strict=True))
                else:
                    outputs = llvm(items, Path(work), "att" if syntax == v.Syntax.GAS else "intel")
                    if syntax == v.Syntax.INTEL:
                        check_prefetch(samples, items, outputs, force, Path(work), args.gnu_as, args.ml64)
                    if args.gnu_as:
                        check_gnu(samples, syntax, listings, items, force, Path(work), args.gnu_as)
            compare(samples, syntax, listings, outputs, force, "ML64" if syntax == v.Syntax.MASM else "LLVM")
            if args.details:
                for (raw, _), text, encoded in zip(samples, listings, outputs, strict=True):
                    if raw != encoded:
                        print(syntax.name, force, raw.hex(), text, encoded.hex() if encoded else "rejected")


if __name__ == "__main__":
    main()
