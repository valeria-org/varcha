import sys
from pathlib import Path
tools, report = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
sys.path.insert(0, str(tools))
import check_xed_inventory as inv
import check_vector_witnesses as cvw
sys.path.pop(0)
# 1. The reviewed check rejects the available siblings of the same IFORMs and a non-EVEX.b record.
for mode in inv.MODES:
    p, _ = inv.profile(mode, "VCVTTBF162IBS_ZMMi8_MASKmskw_ZMMbf16_AVX512", "ALL")
    for h in ("62f57f4868d3", "62f57f0868d3", "62f57f486ad3", "62f17c4858c9"):
        try:
            inv.check_reserved_sae(p, bytes.fromhex(h))
        except ValueError as e:
            continue
        sys.exit(f"accepted {mode} {h}")
    for h in ("62f57f1868d3", "62f57f186ad3"):
        inv.check_reserved_sae(p, bytes.fromhex(h))
print("reserved check: 6 accepted, 12 sibling and unrelated records rejected")
# 2. Dropping one reserved witness from the report fails the audit.
original = cvw.witnesses
def drop(path):
    for row in original(path):
        if not (row["mode"] == "32" and row["input"] == "62f57f186ad3"):
            yield row
cvw.witnesses = drop
try:
    cvw.check(report / "witnesses.tsv")
except ValueError as e:
    print("missing reserved witness fails:", str(e)[:90])
else:
    sys.exit("missing witness accepted")
