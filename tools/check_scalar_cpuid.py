"""Check scalar CPUID expressions against the pinned XED inventory and manuals.

Use the report from check_xed_inventory.py. The independent inputs are the
XED ISA set and instruction identities, mode, chip and witness bytes. See
backends/x86/CPUID-SCALAR.md and CPUID-LEGACY.md for exceptions. No code from the
ZIP is loaded and no witness is executed.
"""
import argparse
from collections import Counter
import csv
from hashlib import sha256
from pathlib import Path
import sys
from zipfile import ZipFile

import varcha as v

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_apx_census import REVISION, cpuid_test, check_cpuid
from check_xed_inventory import profile
sys.path.pop(0)

# Complete XED ISA sets and the selected scalar subset of mixed sets.
SETS = frozenset("""
3DNOW ADOX_ADCX AMD BMI1 BMI2 CET CLDEMOTE CLFLUSHOPT CLFSH CLWB CLZERO CMOV
CMPCCXADD CMPXCHG16B ENQCMD FCMOV FCOMI FRED HRESET INVPCID LAHF LKGS LWP
LZCNT MCOMMIT MONITOR MONITORX MOVBE MOVDIR64B MOVDIRI MOVRS MPX MSRLIST
MSR_IMM PCONFIG PENTIUMREAL POPCNT PREFETCHWT1 RAO_INT RDPID RDPRU RDRAND
RDSEED RDTSCP RDWRFSGS RTM SEP SERIALIZE SMAP SMX TBM TSX_LDTRK UINTR
USER_MSR VTX WAITPKG WBNOINVD WRMSRNS
""".split())
MIXED = {
    "LONGMODE": {"SYSCALL", "SYSRET", "SYSRET64"},
    "SSE": {"SFENCE"},
    "SSE2": {"LFENCE", "MFENCE", "MOVNTI"},
    "SSE42": {"CRC32"},
}
FIELDS_SHA = "07d0039961fd407e335ebbfd76cdce2cfef4460f6a1c58a6497499a701da1697"
WITNESS_SHA = "c25fceb8718e360e11dcde5fff2cdac7e754fbfea0e3ac6cf2a3d75cf9f37125"


# Additional legacy SIMD, x87, state and control forms, plus XOP/FMA4.
# Keep the original mixed-label scalar forms in the first batch only.
LEGACY = frozenset("""
AES AMD_INVLPGB FMA4 FXSAVE FXSAVE64 GFNI IBHF ICACHE_PREFETCH KEYLOCKER
KEYLOCKER_WIDE PBNDKB PCLMULQDQ PENTIUMMMX PKU PREFETCH_NOP PTWRITE SGX SHA SNP SSE
SSE2 SSE2MMX SSE3 SSE3X87 SSE4 SSE42 SSE4a SSEMXCSR SSE_PREFETCH SSSE3
SSSE3MMX SVM VIA_PADLOCK_AES VIA_PADLOCK_MONTMUL VIA_PADLOCK_RNG
VIA_PADLOCK_SHA X87 XOP XSAVE XSAVEC XSAVEOPT XSAVES
""".split())
LEGACY_FIELDS_SHA = "ae745a582a4f5bc49631e24251b73aa285945acdb9eb1938b93176363ed43823"
LEGACY_WITNESS_SHA = "286281d3eb8bf603608be64f0feee50ec82af00da3df0c838c734cadf71df4ac"
MMX_EXT = frozenset("""
MASKMOVQ MOVNTQ PAVGB PAVGW PEXTRW PINSRW PMAXSW PMAXUB PMINSW PMINUB
PMOVMSKB PMULHUW PSADBW PSHUFW SFENCE PREFETCHNTA PREFETCHT0 PREFETCHT1
PREFETCHT2
""".split())


def fields(path, legacy=False):
    include = {label.upper() for label in LEGACY} if legacy else SETS | MIXED.keys()
    selected = {}
    root = f"xed-{REVISION}/datafiles/"
    with ZipFile(path) as archive:
        for member in archive.infolist():
            name = member.filename
            if not (name.startswith(root) and "cpuid" in name and name.endswith(".txt")):
                continue
            if member.file_size > 1_000_000:
                raise ValueError(f"Oversize CPUID file {name}")
            for line in archive.read(member).decode("utf-8-sig").splitlines():
                left, _, right = line.partition("#")[0].partition(":")
                label = left.strip().removeprefix("XED_ISA_SET_")
                if label in include:
                    if label in selected:
                        raise ValueError(f"Duplicate CPUID label {label}")
                    selected[label] = right.split()
    digest = sha256()
    for label, tests in sorted(selected.items()):
        digest.update((" ".join([label, *tests]) + "\n").encode())
    if digest.hexdigest() != (LEGACY_FIELDS_SHA if legacy else FIELDS_SHA):
        raise ValueError(f"Unexpected XED scalar CPUID records {digest.hexdigest()}")
    return {key: tuple(sorted(map(cpuid_test, tests))) for key, tests in selected.items()
            if tests != ["n/a"]}


def witnesses(report, legacy=False):
    def include(row):
        label = row["isa_set"]
        scalar = row["iclass"] in MIXED.get(label, ())
        return (label in LEGACY and not scalar) if legacy else label in SETS or scalar

    with (report / "slots.tsv").open(encoding="utf-8", newline="") as stream:
        slots = {(r["mode"], r["slot"]): (r["iform"], r["iclass"], r["isa_set"])
                 for r in csv.DictReader(stream, delimiter="\t")
                 if r["space"] in {"legacy", "vex", "xop"}
                 and include(r)}
    result = []
    digest = sha256()
    with (report / "witnesses.tsv").open(encoding="utf-8", newline="") as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            key = r["mode"], r["slot"]
            if key not in slots:
                continue
            form, name, label = slots[key]
            record = (*key, form, name, label, r["chip"], r["input"])
            digest.update(("\t".join(record) + "\n").encode())
            result.append(record)
    if digest.hexdigest() != (LEGACY_WITNESS_SHA if legacy else WITNESS_SHA):
        raise ValueError(f"Unexpected XED scalar witnesses {digest.hexdigest()}")
    return result


def expected(table, name, label, mode, raw):
    # AMD documents these selectors separately. XED has no field tests
    # for its 3DNOW, TBM, CLZERO and LWP labels.
    if label == "3DNOW":
        extended = name in {"PF2IW", "PI2FW", "PFNACC", "PFPNACC", "PSWAPD"}
        spec = "ext.80000001.0.edx.30" if extended else "base.80000001.0.edx.31"
    elif label == "RDPRU" and raw in {"f30f01fd", "f34f0f01fd"}:
        # AMD assigns F3 0F 01 FD to RMPQUERY.
        spec = "rmpquery.8000001f.0.eax.6"
    elif label == "LAHF" and mode != "64":
        return None, "legacy LAHF/SAHF"
    elif label == "TBM":
        spec = "tbm.80000001.0.ecx.21"
    elif label == "LWP":
        spec = "lwp.80000001.0.ecx.15"
    elif label == "CLZERO":
        spec = "clzero.80000008.0.ebx.0"
    elif label in {"LONGMODE", "AMD"}:
        spec = "syscall.80000001.0.edx.11"
    elif label == "PENTIUMREAL":
        spec = {"RDTSC": "tsc.1.0.edx.4", "RDMSR": "msr.1.0.edx.5",
                "WRMSR": "msr.1.0.edx.5", "CMPXCHG8B": "cx8.1.0.edx.8",
                "CMPXCHG8B_LOCK": "cx8.1.0.edx.8"}[name]
    elif name in {"ENDBR32", "ENDBR64"}:
        spec = "cet_ibt.7.0.edx.20"
    elif label in {"PENTIUMMMX", "SSE", "SSE_PREFETCH"} and name in MMX_EXT:
        groups = table["SSE"], (cpuid_test("mmxext.80000001.0.edx.22"),)
        return tuple(sorted(groups)), "SSE or MMXExt"
    elif label == "PREFETCH_NOP":
        # XED calls /3 PREFETCHW too. Only the /1 memory opcode has
        # the generic documented CPUID column.
        modrm = bytes.fromhex(raw).split(b"\x0f\x0d", 1)[1][0]
        if modrm >= 0xc0 or (modrm >> 3) & 7 != 1:
            return None, "other 0F 0D"
        spec = "prefetchw.80000001.0.ecx.8"
    elif label == "FMA4":
        spec = "fma4.80000001.0.ecx.16"
    elif label == "XOP":
        spec = "xop.80000001.0.ecx.11"
    elif label == "X87":
        if name in {"FWAIT", "FDISI8087_NOP", "FENI8087_NOP", "FSETPM287_NOP"}:
            return None, "wait or historical x87"
        spec = "fpu.1.0.edx.0"
    elif label == "AMD_INVLPGB":
        spec = "invlpgb.80000008.0.ebx.3"
    elif label == "SVM":
        if name in {"STGI", "SKINIT"}:
            bits = ("svm.80000001.0.ecx.2", "skinit.80000001.0.ecx.12", "svml.8000000a.0.edx.2")
            return tuple(sorted((cpuid_test(b),) for b in bits)), "SVM, SKINIT or SVML"
        spec = "svm.80000001.0.ecx.2"
    elif name == "LOADIWKEY":
        spec = "kl.7.0.ecx.23"
    elif name == "REP_XCRYPTCTR":
        return None, "vendor-specific XCRYPTCTR"
    elif name == "XTEST":
        return tuple(sorted((table[label], (cpuid_test("hle.7.0.ebx.4"),)))), "RTM or HLE"
    else:
        return (table[label.upper()],), "direct"
    return ((cpuid_test(spec),),), spec.split(".")[0]


def verify(archive, report, legacy):
    table = fields(archive, legacy)
    records = witnesses(report, legacy)
    for mode in ("16", "32", "64"):
        forms = set()
        counts = Counter()
        for m, slot, form, name, label, chip, raw in records:
            if m != mode:
                continue
            data = bytes.fromhex(raw)
            p, _ = profile(int(m), form, chip)
            inst = v.decode(p, data)
            if inst.advance != len(data):
                raise ValueError(f"Partial decode {mode} {raw} {form}")
            expression, source = expected(table, name, label, m, raw)
            check_cpuid(inst, expression, data)
            forms.add(form)
            counts[source] += 1
        print(f"{mode}: {sum(counts.values())} witnesses, {len(forms)} IFORMs, {dict(counts)}")


def run(archive, report):
    print("Scalar integer and 3DNow!")
    verify(archive, report, False)
    print("Legacy SIMD, x87, state and control, XOP/FMA4")
    verify(archive, report, True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    run(args.archive, args.report)
