"""Compare Intel XED APX stream fixtures against an installed Varcha package.

Read pinned input and reference members. Neither XED nor machine
code from the archive is built or executed. See backends/x86/APX-XED.md.
"""
import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZipFile

from varcha import Profile, Status, Target, VarchaError, decode, profile_options

REVISION = "65b44abb914477fa25fbe78f0dcc6abd4d6586f1"
# Test number, source name, record count, input hash, reference hash.
STREAMS = (
    (0, "rex2-mod0-dec-in", 768,
     "356591712c980f9408c920077bf5c376321bba218ccf8ac03f37c62ced62c074",
     "73a41aae37c4fc38424d568d408dd5b922fabf0fd4f894eb5929df763d1e8cf6"),
    (1, "rex2-mod1-dec-in", 32768,
     "43f7904708428a6599abb47b835b470bbfe5211ffaa79edf2226dbf969b8fc1f",
     "e114b65ec77df8a3df06a19e687b7f57917a2a2de41fb30901303c7e876a20a4"),
    (29, "gen-enc-layer-apx-f", 4119,
     "26ff357d265d765adae97e6fd94ebd2964fee00ea9511338e548045f59bde726",
     "9fa589a5b806bd589f89bac25615dc3013547f6d4f42d4a6ccbcfb0c0807e2db"),
    (64, "dfv-disas-var", 16,
     "ee04a61bdbe415c9f90c5bac24190d8ca7d201abdc4bddaaa21c67e9d29c9e9e",
     "564c8cc777298a851bff7708b63c8a4cd643568a1a0732fec40bcf779ad6841f"),
)
ALIASES = {"nb": "ae", "nbe": "a", "nl": "ge", "nle": "g", "nz": "ne", "z": "e"}
CONDITION = re.compile(r"^((?:ccmp|ctest|cfcmov|cmov|cmp|set)(?:zu)?)(nbe|nle|nz|nb|nl|z)(xadd)?\b")


def normalized(text):
    """Align spelling conventions while retaining sizes, register order, flags and scale."""
    text = text.lower().removeprefix("{evex} ")
    # LDTILECFG and STTILECFG imply the 512-bit configuration object.
    text = re.sub(r"^(ldtilecfg|sttilecfg) zmmword ptr ", r"\1 ", text)
    text = re.sub(r"\bsal\b", "shl", text)
    text = CONDITION.sub(lambda m: m[1] + ALIASES[m[2]] + (m[3] or ""), text)
    text = re.sub(r"0x[0-9a-f]+", lambda m: str(int(m[0], 16)), text)
    return re.sub(r"\*1\b|\bptr\s+|\s+", "", text)


def pinned(archive, name, digest):
    member = archive.getinfo(f"xed-{REVISION}/tests/tests-apx/{name}")
    if member.file_size > 4_000_000:
        raise ValueError(f"Oversize archive member {name}")
    data = archive.read(member).replace(b"\r\n", b"\n")
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"Unrecognized fixture {name}")
    return data.decode("ascii")


def records(stream, output, test):
    offset = 0
    for line in output.splitlines():
        if line.startswith("#"):
            continue
        fields = line.split()
        pos = 5 if test in (29, 64) else 4
        if fields[:2] != ["XDIS", f"{offset:x}:"]:
            raise ValueError(f"Unexpected XED stream entry {line}")
        data = bytes.fromhex(fields[pos])
        end = offset + len(data)
        if data != stream[offset:end]:
            raise ValueError(f"XED input differs at {offset:#x}")
        yield offset, data, " ".join(fields[pos + 1:]), fields[pos - 1]
        offset = end
    if offset != len(stream):
        raise ValueError("Incomplete XED reference output")


def canonical(raw, encoded, name):
    if raw == encoded:
        return "identical"
    if raw == bytes.fromhex("d5088d444000") and encoded == bytes.fromhex("d5088d0440"):
        return "disp8 zero"
    if raw[0] == 0x62 and raw[:2] == encoded[:2] and raw[3:] == encoded[3:]:
        if raw[2] & 0x83 == 0x81 and raw[2] ^ encoded[2] == 1:
            return "W overrides 66"
        if (name in {"enqcmd", "enqcmds", "invept", "invpcid", "invvpid", "movdir64b"}
                and raw[2] & 128 and raw[2] ^ encoded[2] == 128):
            return "ignored W"
    raise ValueError(f"Unexpected canonical change {raw.hex()} to {encoded.hex()}")


def single_examples(archive, p, disabled):
    """Check all the non-stream tests, including negative profile controls."""
    digest = sha256()
    checked = Counter()
    for test in range(69):
        if test in {row[0] for row in STREAMS}:
            continue
        members = []
        for suffix in ("cmd", "retcode.reference", "stdout.reference"):
            member = archive.getinfo(f"xed-{REVISION}/tests/tests-apx/test-{test:05}/{suffix}")
            if member.file_size > 32_768:
                raise ValueError(f"Oversize archive member {member.filename}")
            buf = archive.read(member).replace(b"\r\n", b"\n")
            digest.update(buf + b"\0")
            members.append(buf.decode("ascii").strip())
        cmd, rc, output = members
        case = f"XED APX test {test}"
        if " -e " in cmd:
            kind = "encoder"
            raw = bytes.fromhex(re.search(r"Encodable!\s+([0-9A-Fa-f]+)", output)[1])
            name = re.search(r"Request: (\w+)", output)[1].lower()
        elif "xed-dec " in cmd:
            kind = "verbose"
            raw = bytes.fromhex(re.search(r"Attempting to decode: (.+)", output)[1])
            if rc == "0":
                name = re.search(r"iclass (\w+)", output)[1].lower()
                size = int(re.search(r"instruction-length (\d+)", output)[1])
                if size != len(raw):
                    raise ValueError(f"{case} length")
        else:
            kind = "short"
            raw = bytes.fromhex(output.splitlines()[0])
        if rc != "0":
            # 'NO_APX' and Ice Lake cases lack the extension. A disabled
            # instruction may still have a complete structural record.
            profile_error = "NO_APX" in cmd or "ICE_LAKE" in cmd
            try:
                i = decode(disabled if profile_error else p, raw)
            except VarchaError as error:
                if error.status != Status.INVALID:
                    raise
            else:
                if not profile_error or i.available or i.replay() != raw:
                    raise ValueError(f"{case} expected rejection")
            if test == 8:
                i = decode(Profile.default(Target.X86), raw)
                if i.available or i.format() != "mov cr18, rbx" or not i.x86_diagnostics().invalid_operand:
                    raise ValueError(f"{case} expected a reserved five-bit control register")
            checked["negative"] += 1
            continue
        i = decode(p, raw)
        if not i.available or i.replay() != raw or i.advance != len(raw):
            raise ValueError(f"{case} unavailable or wrong boundary")
        if kind == "short":
            expected = re.search(r"^SHORT:\s+(.+)$", output, re.MULTILINE)[1]
            # Narrow syntax differences independently scoped to the pinned
            # records. W=1 transfers now use the same GPR32 aliases as XED.
            if test == 9:
                # XED prints addr32 and omits the FS override from SHORT.
                # Intel specifies that both affect the monitored address.
                if raw.hex() != "f36764d598aef7" or expected != "addr32 umonitor r23d":
                    raise ValueError(f"{case} unexpected UMONITOR reference")
                for item in (i, decode(p, i.encode())):
                    addresses = [(u.segment, u.address_bits, u.location.value.base)
                                 for u in item.x86_usage().uses if u.address_bits]
                    if addresses != [(257, 32, 88)] or item.format() != "fs umonitor r23d":
                        raise ValueError(f"{case} lost FS or 32-bit R23D address")
                expected = "fs " + expected.removeprefix("addr32 ")
            elif test in (10, 11):
                wide = "r27" if test == 10 else "r22"
                if (wide + "d" not in expected or
                        i.render(aliases=False).text != i.format().replace(wide + "d", wide)):
                    raise ValueError(f"{case} lost exact GPR spelling")
            elif test == 26:
                expected = expected.replace(", k1,", "{k1},")
            if normalized(i.format()) != normalized(expected):
                raise ValueError(f"{case} {i.format()} compared with {expected}")
        elif i.mnemonic != name:
            raise ValueError(f"{case} {i.mnemonic} compared with {name}")
        encoded = i.encode()
        if kind == "encoder" and raw != encoded:
            raise ValueError(f"{case} expected {raw.hex()}, encoded {encoded.hex()}")
        j = decode(p, encoded)
        if (j.operands, j.effects, j.mnemonic) != (i.operands, i.effects, i.mnemonic):
            raise ValueError(f"{case} changed when re-encoded")
        checked[kind] += 1
    if digest.hexdigest() != "4fb6a8b43429892e14a5d20a1658ebf881e8b4f9c48d61880fb8199a608a19b0":
        raise ValueError("Unexpected revision of XED APX single test cases")
    if checked != {"negative": 10, "verbose": 7, "encoder": 20, "short": 28}:
        raise ValueError(f"Unexpected XED APX case counts {checked}")
    print(f"XED APX single cases verified {dict(checked)}")


def check(zip_path):
    p = Profile.default(Target.X86)
    options = profile_options(Target.X86)
    p = replace(p, options=p.options | options["strict-encoding"])
    disabled = replace(p, options=p.options & ~options["apx"])
    foundation = replace(p, options=p.options | options["no-nci-ndd-nf"])
    label_differences = Counter()
    totals = Counter()
    with ZipFile(zip_path) as archive:
        single_examples(archive, p, disabled)
        for test, name, count, input_hash, expected_hash in STREAMS:
            data = bytes.fromhex(pinned(archive, name + ".txt", input_hash))
            output = pinned(archive, f"test-{test:05}/stdout.reference", expected_hash)
            matched = 0
            for ip, raw, expected, label in records(data, output, test):
                try:
                    i = decode(p, raw, ip)
                    if i.replay() != raw or i.advance != len(raw) or not i.available:
                        raise ValueError("Length, bytes or availability")
                    if normalized(expected) != normalized(i.format()):
                        raise ValueError(f"Printed {i.format()}")
                    off = decode(disabled, raw, ip)
                    if off.available or (off.code, off.operands) != (i.code, i.operands):
                        raise ValueError("Disabled APX changed identity or retained availability")
                    if test == 29:
                        # The XED _N3 label and the APX rev. 7 CPUID tables
                        # are different classifications. Check both explicitly.
                        base = decode(foundation, raw, ip)
                        if base.available == label.endswith("_N3"):
                            if base.available:
                                if i.mnemonic not in {"pop2", "pop2p", "push2", "push2p"}:
                                    raise ValueError("Unexpected APX_F stack classification")
                            elif raw[0] != 0x62 or raw[3] & 0x14:
                                raise ValueError("Expected promoted ND=NF=0 case")
                            label_differences[label] += 1
                    encoded = i.encode()
                    reason = canonical(raw, encoded, i.mnemonic)
                    if raw != encoded:
                        j = decode(p, encoded, ip)
                        if (i.code, i.modifiers, i.operands, i.effects, i.flow) != (
                                j.code, j.modifiers, j.operands, j.effects, j.flow):
                            raise ValueError("Canonicalization changed the decoded instruction")
                    totals[reason] += 1
                    matched += 1
                except Exception as exc:
                    raise ValueError(f"XED {test} at {ip:#x}, {raw.hex()} {expected}") from exc
            if matched != count:
                raise ValueError(f"{name} matched {matched} of {count}")
            print(f"XED {name} matched {matched} records, {len(data)} bytes")
    if totals != {"identical": 36834, "W overrides 66": 830, "ignored W": 6, "disp8 zero": 1}:
        raise ValueError(f"Unexpected canonical counts {totals}")
    if label_differences != {"APX_F": 642, "APX_F_LZCNT": 8, "APX_F_POPCNT": 8,
                             "APX_F_BMI1": 8, "APX_F_N3": 4}:
        raise ValueError(f"Unexpected APX label differences {label_differences}")
    print(f"APX rev. 7 feature gates differ from the XED label suffix on {sum(label_differences.values())} rows")
    print(f"XED APX verified {sum(totals.values())} records, {dict(totals)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    check(parser.parse_args().archive)
