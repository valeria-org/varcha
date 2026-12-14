"""Check A64 Should-Be fields externally. No Varcha library is imported."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a64_inventory.pstate import masks
from movprfx.oracle import DIGEST, leaves, listing23, run, words


def main(source, compiler):
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    a64, = [x for x in json.loads(raw)["instructions"] if x["name"] == "A64"]
    records = {x["name"]: x for x in leaves(a64)}
    expected = {"SB_only_barriers": (0xd50330ff, 0, 0xf00),
                "SMULH_64_dp_3src": (0x9b407c00, 0x1f03ff, 0x7c00),
                "UMULH_64_dp_3src": (0x9bc07c00, 0x1f03ff, 0x7c00)}
    for name in ("FCMP", "FCMPE"):
        for ty, view in [(0, "S"), (1, "D"), (3, "H")]:
            base = 0x1e202000 | ty << 22 | int(name == "FCMPE") << 4
            expected[f"{name}_{view}Z_floatcmp"] = base | 8, 0x3e0, 0x1f0000
            expected[f"{name}_{view}_floatcmp"] = base, 0x1f03e0, 0

    # Compare every Rn/Rm for FP. For multiply-high, vary Ra on all 12
    # inventory register combinations. SB has only the CRm field to vary.
    probes = {}
    warn = {}
    for key, fields in expected.items():
        fixed, variable, should = masks(records[key])
        assert (fixed, variable, should) == fields
        if key.endswith("_dp_3src"):
            group = [w & ~should | ra << 10 for w in words(records[key]) for ra in range(32)]
        elif key.endswith("_barriers"):
            group = [fixed | crm << 8 for crm in range(16)]
        else:
            group = [fixed | n << 5 | m << 16 for n in range(32) for m in range(32)]
        for w in group:
            canonical = fixed | w & variable
            assert w not in probes
            if canonical != w and not key.endswith("_floatcmp"):
                warn[len(probes)] = "potentially undefined instruction encoding"
            probes[w] = canonical, key.split("_")[0].lower()
    assert len(probes) == 13072 and len(warn) == 759
    assert sum(w != v[0] for w, v in probes.items()) == 6711

    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    assert "LLVM version 23.1.5" in subprocess.check_output([compiler, "--version"], text=True)
    current, unknown = listing23(Path(compiler).parent, probes)
    assert not unknown
    lines = [" ".join(map(str, w.to_bytes(4, "little"))) for w in probes]
    mc, warnings = run(lines, None, disassemble=True)
    assert warnings == warn
    for (w, text), (canonical, printed) in zip(current, mc, strict=True):
        text = " ".join(text.lower().split())
        assert text == " ".join(printed.lower().split())
        assert (canonical, text.split()[0]) == probes[w], (hex(w), printed, hex(canonical))
        print(f"{w:08x} {canonical:08x} {text}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run reference checks with assertions enabled")
    main(*sys.argv[1:])
