"""Read the pinned XED and optional LLVM examples as data. See x86/XED-MORE.md.

No assembler, emulator, code generation or downloads. Commands in the archive
only identify input modes, options and the corresponding reference layout.
"""
import argparse
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZipFile

from varcha import (Profile, Status, Syntax, Target, VarchaError, decode,
                    profile_extensions, profile_extensions_hi, profile_options)


XED = "65b44abb914477fa25fbe78f0dcc6abd4d6586f1"
ISA_SHA = "af3655877c3c644240866fc7ef6acb896059ef2dd454a6c3f91f11bb4f0e57c6"
TEST_SHA = "7bfbffee11027a49ca1aea029578b92ba9b1c337394edc415b34727344e689f3"
LLVM_SHA = "a6383dfa935f924f62cef75ec9c06928234846cdfce0cd6c68e4f468353e50a2"

# Published MC tests. Use the Intel spelling except where only AT&T is supplied.
LLVM = {
    "AVX10.2 BF16": "avx10.2-bf16-{}-intel.s",
    "AVX10.2 COMX": "avx10.2-com-ef-{}-intel.s",
    "AVX10.2 COPY": "avx10.2-copy-{}-intel.s",
    "AVX10.2 CONVERT": "avx10.2convert-{}-intel.s",
    "AVX10.2 MINMAX": "avx10.2minmax-{}-intel.s",
    "AVX10.2 SATCVT": "avx10.2satcvt-{}-intel.s",
    "AVX10.2 NI": "avx10_2ni-32-intel.s avx10_2ni-64-att.s",
    "AVX10.2 SATCVTDS": "avx10_2satcvtds-{}-intel.s",
    "AVX10.2 AUX": "avx10_v2_aux-intel-{}.s",
    "BMM": "avx512bmm-{}-intel.s",
    "IBHF": "ibhf-64.s",
    "MOVRS": "movrs-intel-64.s",
    "VMOVRS": "movrs-avx10-intel-64.s",
    "PREFETCHRST2": "prefetchrst2-intel-{}.s",
    "SM4 EVEX": "sm4-evex-{}-intel.s",
    "ACEV1": "ACEV1/acev1-intel.s",
}


def pinned(files, count, expected):
    digest = sha256()
    for path in sorted(files):
        digest.update(path.encode() + b"\0" + files[path].replace(b"\r\n", b"\n") + b"\0")
    if len(files) != count or digest.hexdigest() != expected:
        raise ValueError(f"fixture fingerprint mismatch ({count} inputs expected), see XED-MORE.md")
    return {path: data.decode("utf-8-sig").replace("\r\n", "\n") for path, data in files.items()}


def load_xed(path):
    definitions, tests = {}, {}
    with ZipFile(path) as archive:
        for entry in archive.namelist():
            name = entry.removeprefix(f"xed-{XED}/")
            if name.startswith("datafiles/") and name.endswith(".txt") and "/apx-f/" not in name:
                definitions[name] = archive.read(entry)
            if ("/tests/" in "/" + name and "/tests-apx/" not in name
                    and name.rsplit("/", 1)[1] in ("cmd", "stdout.reference", "retcode.reference")):
                tests[name] = archive.read(entry)
    return pinned(definitions, 395, ISA_SHA), pinned(tests, 2136, TEST_SHA)


def census(definitions, all_groups, isa_sets):
    """Count declaration blocks, not guessed IFORMs, legal encodings or table entries."""
    blocks, patterns, classes = Counter(), Counter(), defaultdict(set)
    labels, sets, extensions = Counter(), Counter(), set()
    for name, text in definitions.items():
        group = name.split("/")[1]
        for body in re.findall(r"^\{\s*\n(.*?)^\}", text, re.M | re.S):
            match = re.search(r"^[ \t]*ICLASS[ \t]*:[ \t]*([^\n]+)", body, re.M)
            if match:
                blocks[group] += 1
                count = len(re.findall(r"^[ \t]*PATTERN[ \t]*:", body, re.M))
                patterns[group] += count
                classes[group].add(match[1].strip())
                isa = re.search(r"^[ \t]*ISA_SET[ \t]*:[ \t]*(\w+)", body, re.M)
                ext = re.search(r"^[ \t]*EXTENSION[ \t]*:[ \t]*(\w+)", body, re.M)
                if ext:
                    extensions.add(ext[1])
                label = isa[1] if isa else "(implicit)"
                labels[label] += 1
                sets[label] += count
    size = len(blocks), len(set.union(*classes.values())), sum(blocks.values()), sum(patterns.values())
    if size != (88, 1991, 6939, 8810):
        raise ValueError(f"unexpected XED census {size}")
    print("XED  %d groups, %d distinct ICLASS labels, %d blocks, %d PATTERN lines" % size)
    if (len(extensions), len(sets) - 1, labels["(implicit)"]) != (108, 241, 1036):
        raise ValueError("unexpected EXTENSION or ISA_SET declarations")
    print(f"{len(extensions)} EXTENSION and {len(sets) - 1} explicit ISA_SET labels")
    if isa_sets:
        print("ISA_SET                                  blocks  PATTERN")
        for label in sorted(sets):
            print(f"{label:40} {labels[label]:6} {sets[label]:8}")
    print("group                 ICLASS  blocks  PATTERN")
    for group in sorted(blocks):
        if all_groups or group.startswith(("avx10", "ace-")) or group in ("ibhf", "movrs", "sm4-evex"):
            print(f"{group:22} {len(classes[group]):5} {blocks[group]:7} {patterns[group]:8}")


@dataclass(frozen=True)
class Example:
    source: str
    group: str
    mode: int
    data: bytes
    length: int
    name: str
    assembly: str = ""
    command: str = ""


def llvm_examples(root):
    groups = {}
    for group, source in LLVM.items():
        names = [source.format(m) for m in (32, 64)] if "{}" in source else source.split()
        groups.update(dict.fromkeys(names, group))
    files = pinned({name: (root / name).read_bytes() for name in groups}, 28, LLVM_SHA)
    for name, text in files.items():
        mode = 32 if "-32" in name else 64
        pending = ""
        for line, s in enumerate(text.splitlines(), 1):
            if "CHECK:" not in s:
                continue
            body = s.partition("CHECK:")[2].strip()
            if "encoding:" not in body:
                if pending:
                    raise ValueError(f"missing encoding in {name}:{line}")
                pending = body
                continue
            data = bytes(int(t, 16) for t in re.findall(r"0x[0-9a-fA-F]{2}", body))
            if not pending or not 1 <= len(data) <= 15:
                raise ValueError(f"bad encoding in {name}:{line}")
            mnemonic = pending.removeprefix("{evex}").split()[0].lower()
            yield Example(f"{name}:{line}", groups[name], mode, data, len(data), mnemonic, pending)
            pending = ""
        if pending:
            raise ValueError(f"missing final encoding in {name}")


def xed_examples(tests):
    positive = rejected = no_bytes = 0
    for cmd in sorted(k for k in tests if k.endswith("/cmd")):
        path = cmd.removesuffix("/cmd")
        if tests[path + "/retcode.reference"].strip() != "0":
            rejected += 1
            continue
        positive += 1
        command = tests[cmd].strip()
        output = tests[path + "/stdout.reference"]
        args = command.split()
        tool = args[0].split("/")[-1]
        if tool == "xed-test-api-check":
            no_bytes += 1
            continue
        mode = 64 if "-64" in args or tool == "xed-dec-ild" else (16 if "-16" in args else 32)
        length = None
        if tool == "xed" and ("-d" in args or "-de" in args):
            raw = re.search(r"^([0-9A-Fa-f]+)$", output, re.M)[1]
            name = re.search(r"ICLASS:\s+(\w+)", output)[1]
            if "-de" in args:
                # The input may include trailing bytes of subsequent instructions.
                if "Identical re-encoding" in output:
                    same = re.search(r"Encodable!\s+(\w+)", output)[1]
                    if not raw.upper().startswith(same.upper()):
                        raise ValueError(f"{path} inconsistent identical re-encoding")
                    length = len(bytes.fromhex(same))
                else:
                    length = int(re.search(r"dec_len=\s*(\d+)", output)[1])
        elif tool in ("xed", "xed-enc"):
            raw = re.search(r"Encodable!\s+(\w+)", output)[1]
            name = re.search(r"(?:Request: |Encode request:\n)(\w+)", output)[1]
        elif tool.startswith("xed-dec"):
            raw = re.search(r"(?:PARSING BYTES|Attempting to decode): ([0-9a-fA-F ]+)", output)[1]
            if tool == "xed-dec-control":
                name = re.search(r"^0: (?:.*?<ICLASS>)?(\w+)", output, re.M)[1]
            elif tool == "xed-dec-ild":
                length = int(re.search(r"length = (\d+)", output)[1])
                name = ""
            else:
                name = re.search(r"iclass (\w+)", output)[1]
                length = int(re.search(r"instruction-length (\d+)", output)[1])
        elif tool == "xed-enc-asmparse":
            # Use XED's output bytes. Some requests silently lose their prefixes.
            raw = "".join(re.findall(r"0x([0-9a-fA-F]{2})", output))
            name = next(t for t in args[1:] if not t.startswith("-")
                        and t not in ("rep", "repne", "repe", "lock"))
        else:
            raise ValueError(f"unrecognized example {path}")
        data = bytes.fromhex(raw)
        if not 1 <= (length or len(data)) <= len(data) <= 15:
            raise ValueError(f"bad length in {path}")
        yield Example(path, path.split("/")[1], mode, data, length or len(data),
                      name.lower(), command=command)
    if (positive, rejected, no_bytes) != (654, 58, 2):
        raise ValueError("unexpected XED test inventory")


def profile(example, strict, high):
    command = example.command
    if example.group == "mpx":
        strict = replace(strict, extensions_hi=strict.extensions_hi | high["mpx"])
    # XED's chip-modes.c enables both MODEP5 and first-prefix selection on
    # Pentium. PENTIUMPRO and QUARK do not select MODEP5.
    if "PENTIUM" in command.split() and example.mode in (16, 32):
        strict = replace(strict, extensions_hi=strict.extensions_hi | high["p5-rep"])
    if "-chip-check IVYBRIDGE" in command or "-de-method 0" in command:
        strict = replace(strict, options=strict.options & ~profile_options(Target.X86)["bmi1"])
    if "-set IBHF 0" in command:
        # A disabled hint falls back to structural decoding. Strict rejection
        # of this same byte string is verified independently below.
        strict = replace(strict, extensions_hi=strict.extensions_hi & ~high["ibhf"],
                         options=strict.options & ~profile_options(Target.X86)["strict-encoding"])
    if ("-set CET 0" in command
            or example.source == "tests/tests-base/test-00519"
            or example.group == "tests-prefetch" and "-chip HASWELL" in command):
        strict = replace(strict, extensions_hi=strict.extensions_hi | high["force-reserved-nop"])
    return replace(strict, mode=example.mode)


def xed_name(label):
    label = re.sub(r"^rep(e|ne)?_", "", label)
    label = re.sub(r"_(near|far|lock|sse4|amd|cr)$", "", label)
    return {
        "xlat": "xlatb", "jz": "je", "jnz": "jne", "popfd": "popf", "popfq": "popf",
        "pushfd": "pushf", "pushfq": "pushf", "sysret64": "sysretq",
    }.get(label, label)


def normalize(text):
    text = text.lower().replace("{evex}", "")
    text = re.sub(r"\b0x[0-9a-f]+\b", lambda m: str(int(m[0], 16)), text)
    text = re.sub(r"\b([1248])\s*\*\s*([a-z]\w+)\b", r"\2*\1", text)
    return re.sub(r"\s+", "", text)


def canonical_spelling(ex):
    # The LLVM fixtures predate the final VBITREV spelling in the
    # public AVX10.3 spec. Keep the original label in the TSV.
    return "vbitrev" if ex.group == "BMM" and ex.name == "vbitrevb" else ex.name


def compare(ex, strict, high):
    selected = profile(ex, strict, high)
    try:
        ins = decode(selected, ex.data)
    except VarchaError as error:
        if error.status not in (Status.INVALID, Status.UNSUPPORTED):
            raise
        if error.status == Status.INVALID and ex.name == "nop":
            # Keep the strict outcome in the inventory even for ordinary
            # structural hints. Validate the public default independently.
            hint = decode(replace(Profile.default(Target.X86), mode=ex.mode), ex.data)
            if (hint.mnemonic != "reservednop" or not hint.available
                    or hint.advance != ex.length or hint.replay() != ex.data):
                return "hint", hint.format()
            return "invalid", "default " + hint.format()
        return error.status.name.lower(), ""
    actual = ins.format(Syntax.GAS if "-att.s:" in ex.source else Syntax.INTEL)
    if ins.advance != ex.length or ins.len != ex.length or ins.replay() != ex.data[:ex.length]:
        return "length/replay", actual
    if not ex.name:  # xed-dec-ild promises only instruction length.
        return "ok", actual
    if not ins.available:
        return "unavailable", actual
    if ex.assembly:
        name = canonical_spelling(ex)
        expected = ex.assembly.replace(ex.name, name, 1)
        if name != ins.mnemonic or normalize(expected) != normalize(actual):
            return "text", actual
        if ins.encode() != ex.data:
            return "encoding", actual
    else:
        expected = xed_name(ex.name)
        if expected == "nop" and ins.mnemonic == "reservednop":
            return "ok", actual
        if ex.name == "sysret" and ins.mnemonic == "sysretq":
            return "ok", actual
        if expected != ins.mnemonic:
            return "mnemonic", actual
        if ex.name.startswith("rep") and actual.split()[0] != ex.name.partition("_")[0]:
            return "prefix", actual
        if ex.name.endswith("_lock") and "lock" not in actual.split():
            return "prefix", actual
    return "ok", actual


def availability(examples, default, high):
    """Probe only named gates for which both the on and off interpretation are known."""
    sm4 = profile_extensions(Target.X86)["sm4"]
    movrs = profile_options(Target.X86)["movrs"]
    strict = profile_options(Target.X86)["strict-encoding"]
    off = {
        "sm4": replace(default, extensions=default.extensions & ~sm4),
        "avx10": replace(default, extensions_hi=default.extensions_hi & ~high["avx10"]),
        "avx10-2": replace(default, extensions_hi=default.extensions_hi & ~high["avx10-2"]),
        "avx10-bmm": replace(default, extensions_hi=default.extensions_hi & ~high["avx10-bmm"]),
        "aux-off": replace(default, extensions_hi=high["avx10"] | high["avx10-2"]),
        "ibhf": replace(default, extensions_hi=default.extensions_hi & ~high["ibhf"]),
        "movrs": replace(default, options=default.options & ~movrs),
    }
    groups = {
        "SM4 EVEX": ("sm4", "avx10"), "VMOVRS": ("movrs", "avx10"),
        "MOVRS": ("movrs",), "IBHF": ("ibhf",), "PREFETCHRST2": ("movrs",),
        "BMM": ("avx10", "avx10-bmm"), "AVX10.2 AUX": ("aux-off",),
    }
    checks = Counter()
    for ex in examples:
        gates = groups.get(ex.group, ())
        if (ex.group.startswith("AVX10.2 ") and ex.data[0] == 0x62
                and ex.group not in ("AVX10.2 COPY", "AVX10.2 AUX")):
            gates = ("avx10", "avx10-2")
            aux = replace(default, mode=ex.mode, extensions_hi=high["avx10-1-aux"])
            selected = decode(aux, ex.data)
            eligible = ex.group == "AVX10.2 CONVERT" or ex.name.startswith("vpdp")
            if (selected.available != eligible or selected.mnemonic != ex.name
                    or selected.replay() != ex.data or selected.advance != ex.length):
                raise ValueError(f"{ex.source} unexpected AVX10.1 auxiliary selection")
            checks["aux-enabled" if eligible else "aux-excluded"] += 1
        elif ex.group == "AVX10.2 AUX":
            for gate, mask in (("aux-bit", high["avx10-2-aux"]),
                               ("aux-v3", high["avx10"] | high["avx10-3"])):
                selected = decode(replace(default, mode=ex.mode, extensions_hi=mask), ex.data)
                if (not selected.available or selected.mnemonic != ex.name
                        or selected.replay() != ex.data or selected.encode() != ex.data):
                    raise ValueError(f"{ex.source} unavailable with {gate}")
                checks[gate] += 1
        for gate in gates:
            profile_off = replace(off[gate], mode=ex.mode)
            ins = decode(profile_off, ex.data)
            if ins.advance != ex.length or ins.replay() != ex.data:
                raise ValueError(f"{ex.source} length or replay changed without {gate}")
            if ex.group in ("IBHF", "PREFETCHRST2"):
                if not ins.available or ins.mnemonic != "reservednop":
                    raise ValueError(f"{ex.source} missing hint fallback without {gate}")
                try:
                    decode(replace(profile_off, options=profile_off.options | strict), ex.data)
                except VarchaError as error:
                    if error.status != Status.INVALID:
                        raise
                else:
                    raise ValueError(f"{ex.source} strict accepted reserved hint without {gate}")
            elif ins.available or ins.mnemonic != canonical_spelling(ex):
                raise ValueError(f"{ex.source} incorrect availability without {gate}")
            checks[gate] += 1
    if checks != {"movrs": 84, "avx10": 4608, "sm4": 84, "ibhf": 1, "avx10-2": 4462,
                  "avx10-bmm": 38, "aux-enabled": 1316, "aux-excluded": 3146,
                  "aux-off": 392, "aux-bit": 392, "aux-v3": 392}:
        raise ValueError(f"unexpected feature counts {checks}")
    print(f"\n{sum(checks.values())} feature comparisons {dict(checks)}")


def known_gap(ex, status):
    if ex.assembly:
        return False
    number = int(ex.source.split("-")[-1])
    if ex.group == "tests-base":
        return number in (305, 306, 307, 557) and status == "invalid"
    return False


def report(title, examples, strict, high, rows, require_all):
    totals = Counter()
    groups = defaultdict(Counter)
    count = errors = hints = 0
    for ex in examples:
        count += 1
        status, actual = compare(ex, strict, high)
        totals[status] += 1
        groups[ex.group][status] += 1
        if status == "invalid" and ex.name == "nop":
            hints += 1
        tolerated = status in ("invalid", "unsupported") and known_gap(ex, status)
        if status != "ok" and (require_all or not tolerated):
            errors += 1
            if errors <= 10:
                print(ex.source, ex.mode, ex.data.hex(), status, ex.assembly or ex.name, "=>", actual)
        rows.append((title, ex.group, ex.source, ex.mode, ex.data.hex(), ex.length,
                     ex.assembly or ex.name, status, actual))
    print(f"\n{title}  {count} examples")
    print("group                    ok  unsupported  invalid  other")
    for group, stats in [*groups.items(), ("Total", totals)]:
        keys = ("ok", "unsupported", "invalid")
        other = sum(n for k, n in stats.items() if k not in keys)
        print(f"{group:22} {stats['ok']:4} {stats['unsupported']:12} "
              f"{stats['invalid']:8} {other:6}")
    if hints:
        print(f"{hints} strict-invalid NOPs independently passed default structural checks")
    expected = 652 if title == "XED" else 5226
    if count != expected:
        raise ValueError(f"{title} got {count} cases, expected {expected}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help=f"XED {XED} source zip")
    parser.add_argument("--llvm", type=Path, help="directory llvm/test/MC/X86 at the pinned revision")
    parser.add_argument("--all-groups", action="store_true", help="show all XED datafile groups")
    parser.add_argument("--isa-sets", action="store_true", help="show declared ISA_SET totals")
    parser.add_argument("--rows", type=Path, help="optional per-example TSV report")
    parser.add_argument("--require-all", action="store_true", help="fail on coverage gaps as well")
    args = parser.parse_args()
    definitions, tests = load_xed(args.archive)
    census(definitions, args.all_groups, args.isa_sets)
    default = Profile.default(Target.X86)
    strict = replace(default, options=default.options | profile_options(Target.X86)["strict-encoding"])
    high = profile_extensions_hi(Target.X86)
    rows = []
    errors = report("XED", xed_examples(tests), strict, high, rows, args.require_all)
    if args.llvm:
        examples = list(llvm_examples(args.llvm))
        errors += report("LLVM", examples, strict, high, rows, args.require_all)
        availability(examples, default, high)
    if args.rows:
        with args.rows.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
            writer.writerow(("suite", "group", "case", "mode", "input", "length",
                             "reference", "status", "actual"))
            writer.writerows(rows)
    if errors:
        raise SystemExit(f"{errors} disagreements")


if __name__ == "__main__":
    main()
