"""Static CPUID and availability checks for the pinned VEX and EVEX inventory.

Use the XED source archive and the report from check_xed_inventory.py.
See backends/x86/CPUID-VECTOR.md for the SDM corrections. Instructions are
never executed. Only the XED side of the report selects expectations.
"""
import argparse
from collections import Counter, defaultdict
import csv
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import re
import sys
from zipfile import ZipFile

import varcha as v

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_apx_census import REVISION, cpuid_test, check_cpuid
from check_xed_inventory import RESERVED_SAE_WITNESSES, check_reserved_sae, defaults, profile
sys.path.pop(0)


def field(text):
    # The low-byte AVX10 and ACE version fields are minimums.
    if re.fullmatch(r"(avx10_ver[123]\.24\.0\.ebx|ace_vsn[12]\.1d\.2\.eax)\[0:7\]=[123]", text):
        name, leaf, subleaf, reg = text.split(".")
        if name[-1] != text[-1]:
            raise ValueError(f"Bad version field {text}")
        return int(leaf, 16), int(subleaf, 16), reg[:3], 255, int(text[-1]), True
    return cpuid_test(text)


def fields(archive, labels):
    groups = defaultdict(set)
    with ZipFile(archive) as source:
        for member in source.infolist():
            name = member.filename
            if not (name.startswith(f"xed-{REVISION}/datafiles/") and "cpuid" in name and name.endswith(".txt")):
                continue
            if member.file_size > 1_000_000:
                raise ValueError(f"Oversize CPUID file {name}")
            for line in source.read(member).decode("utf-8-sig").splitlines():
                left, _, right = line.partition("#")[0].partition(":")
                label = left.partition(",")[0].strip().removeprefix("XED_ISA_SET_")
                if label in labels:
                    groups[label].add(tuple(right.split()))
    if groups.keys() != labels:
        raise ValueError(f"Missing XED sets {labels - groups.keys()}")
    digest = sha256()
    for label, paths in sorted(groups.items()):
        for path in sorted(paths):
            digest.update((" ".join([label, *path]) + "\n").encode())
    if digest.hexdigest() != "5d2071fe58db8d66d4aebcb9aa6c20f6478b13565814ef7334cecb5bdd53a25d":
        raise ValueError(f"Unexpected XED vector CPUID fields {digest.hexdigest()}")
    return groups


def expected(table, label, name):
    choices = set()
    for tests in table[label]:
        # SDM Volume 2. See CPUID-VECTOR.md for the specific tables.
        if label == "AVX" and name == "VPCLMULQDQ":
            tests += ("pclmulqdq.1.0.ecx.1",)
        if label in {"AVX512_BF16_128", "AVX512_BF16_256"} and tests == ("bf16.7.1.eax.5",):
            tests += ("avx512vl.7.0.ebx.31",)
        if label.startswith(("AVX512_VAES_", "AVX512_GFNI_", "AVX512_VPCLMULQDQ_")):
            tests = tuple(t for t in tests if t not in {"pclmulqdq.1.0.ecx.1", "aes.1.0.ecx.25"}
                          and not (t == "avx512f.7.0.ebx.16" and not label.endswith("_512")))
        choices.add(tuple(sorted(map(field, tests))))
    return tuple(sorted(choices))


def run(archive, report):
    with (report / "slots.tsv").open(encoding="utf-8", newline="") as stream:
        slots = {(r["mode"], r["slot"]): (r["iform"], r["iclass"], r["isa_set"])
                 for r in csv.DictReader(stream, delimiter="\t")
                 if r["space"] in ("evex", "vex") and r["status"] != "MODE" and r["isa_set"] != "FMA4"
                 and r["isa_set"].startswith(("AVX", "AMX", "ACE", "VAES", "VPCLMUL",
                                              "SM3", "SM4", "SHA512", "FMA", "F16C"))}
    table = fields(archive, {label for _, _, label in slots.values()})
    expectations = {(label, name): expected(table, label, name) for _, name, label in set(slots.values())}
    unadjusted = {label: tuple(sorted(set(tuple(sorted(map(field, path))) for path in paths)))
                  for label, paths in table.items()}
    counts, fixes, profiles = Counter(), Counter(), Counter()
    digest = sha256()
    reached = set()
    forms = set()
    reserved = set()

    with (report / "witnesses.tsv").open(encoding="utf-8", newline="") as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            key = r["mode"], r["slot"]
            if key not in slots:
                continue
            form, name, label = slots[key]
            reached.add(key)
            forms.add((key[0], form))
            record = (*key, form, name, label, r["chip"], r["input"])
            digest.update(("\t".join(record) + "\n").encode())
            raw = bytes.fromhex(r["input"])
            mode = int(key[0])
            p, _ = profile(mode, form, r["chip"])
            inst = v.decode(p, raw)
            if inst.advance != len(raw):
                raise ValueError(f"Partial decode {mode} {raw.hex()} {form}")
            expression = expectations[label, name]
            counts[mode] += 1
            if (mode, form, r["input"]) in RESERVED_SAE_WITNESSES:
                # Reviewed reserved-bf16-sae record (AVX-CENSUS.md): unavailable
                # with an invalid-operand #UD, so it states no CPUID requirement.
                # The IFORM's available witnesses keep the comparison.
                check_reserved_sae(p, raw)
                if inst.x86_cpuid() is not None:
                    raise ValueError(f"{raw.hex()} reserved-bf16-sae record with CPUID {inst.x86_cpuid()}")
                reserved.add((mode, form, r["input"]))
            else:
                check_cpuid(inst, expression, raw)
            if expression != unadjusted[label]:
                fixes[label] += 1

            # AVX10.1 covers the legacy vector subset. Check that removing
            # the alternative actually deactivates the operation. Retain APX
            # for EGPR address fields, which are outside the ISA-set column.
            if label.startswith("AVX512") and any("avx10_ver1.24.0.ebx[0:7]=1" in path for path in table[label]):
                _, _, hi, flags = defaults(mode)
                feature = next((f for f in ("gfni", "vaes", "vpclmulqdq") if label.startswith("AVX512_" + f.upper() + "_")), None)
                bits = flags["apx"] | (flags[feature] if feature else 0)
                cases = [(bits, hi["avx10"], True), (bits, 0, False)]
                if feature:
                    cases.append((flags["apx"], hi["avx10"], False))
                for opts, optional, active in cases:
                    test = v.decode(replace(p, options=opts, extensions_hi=optional), raw)
                    if test.code != inst.code or test.available != active:
                        raise ValueError(f"AVX10.1 availability {record} {opts} {optional}, expected {active}")
                    profiles[active] += 1
    if digest.hexdigest() != "c3ce1588cc6aeb1c45e2a0d13dc91626cef61ae58ff76cbed409a4547befb8a8":
        raise ValueError(f"Unexpected XED vector witnesses {digest.hexdigest()}")
    if reserved != RESERVED_SAE_WITNESSES:
        raise ValueError(("reserved-bf16-sae witnesses", sorted(reserved)))
    metrics = (len(table), len(set(expectations.values())), len(slots), len(forms), sum(fixes.values()))
    if (reached != slots.keys() or metrics != (156, 75, 17621, 16566, 634)
            or counts != {16: 21526, 32: 22767, 64: 41908} or profiles != {False: 60204, True: 59667}):
        raise ValueError((metrics, counts, profiles, fixes))
    print(f"CPUID on {len(slots)} vector slots, {len(forms)} mode/IFORM pairs", counts)
    print("Intel manual corrections by XED set", fixes)
    print("AVX10.1 profile availability", profiles)
    print(f"{sum(counts.values()) - sum(fixes.values()) - len(reserved)} direct XED expressions,"
          f" {len(reserved)} reserved-bf16-sae records without a CPUID requirement")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    run(args.archive, args.report)
