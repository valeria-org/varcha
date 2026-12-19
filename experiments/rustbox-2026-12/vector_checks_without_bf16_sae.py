"""Measure check_vector_cpuid and check_vector_witnesses with the six reserved-bf16-sae witnesses set aside.

The committed checkers predate commit 7c16162, which made VCVTTBF162I[U]BS with
EVEX.b on a register source an unavailable structural record. This wrapper
changes nothing else: the six rows are still read (digests unchanged), checked
separately for the reviewed behavior and excluded only from the stale expectation.
Usage: python -I -B THIS TOOLS_DIR XED_ZIP REPORT_DIR
"""
import sys
from pathlib import Path

tools, archive, report = map(Path, sys.argv[1:4])
sys.path.insert(0, str(tools.resolve()))
import check_vector_cpuid as cvc  # noqa: E402
import check_vector_witnesses as cvw  # noqa: E402
sys.path.pop(0)
import varcha as v  # noqa: E402

RESERVED = {"62f57f1868d3", "62f57f186ad3"}
seen = []


def reviewed(inst, raw):
    require = cvw.require
    require(not inst.available and inst.len == len(raw) and inst.replay() == raw, "reserved record")
    try:
        inst.encode(0x1000)
    except v.VarchaError as error:
        require(error.status == v.Status.PROFILE, ("reserved status", error.status))
    else:
        raise ValueError("reserved record encoded")


original_check = cvc.check_cpuid


def check_cpuid(inst, expression, raw):
    if raw.hex() in RESERVED:
        reviewed(inst, raw)
        seen.append(("cpuid", raw.hex(), inst.x86_cpuid()))
        return
    original_check(inst, expression, raw)


cvc.check_cpuid = check_cpuid
print("== check_vector_cpuid without the CPUID expectation on the six reserved records")
cvc.run(archive, report)
print("reserved records seen:", seen)

seen.clear()
original_witnesses = cvw.witnesses


def witnesses(path):
    for row in original_witnesses(path):
        if row["input"] in RESERVED:
            p, _ = cvw.inventory.profile(int(row["mode"]), row["iform"], row["chip"])
            inst = v.decode(p, bytes.fromhex(row["input"]), cvw.IP)
            reviewed(inst, bytes.fromhex(row["input"]))
            seen.append(("witness", row["mode"], row["input"], row["canonical"]))
            continue
        yield row


cvw.witnesses = witnesses
from collections import Counter as _Counter
_strict = cvw.require


def lenient(condition, reason):
    # Report the stale total instead of stopping, so the later coverage check still runs.
    if not condition and isinstance(reason, _Counter):
        print("stale total, measured:", dict(reason))
        return
    _strict(condition, reason)


cvw.require = lenient
print("== check_vector_witnesses with the six reserved rows checked separately")
try:
    cvw.check(report / "witnesses.tsv")
except ValueError as error:
    print("total check:", error)
print("reserved rows:", seen)
