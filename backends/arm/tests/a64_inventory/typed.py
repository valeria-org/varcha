"""Inputs for the Rust constructor audit. Requires no Varcha library binary."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[4]
# Import the inventory reader and Python types only. Neither the SDK nor
# the decoder participates in the selection of reference words.
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "bindings/python")]
import check_aarchmrs as arm


def verified(source, llc):
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == arm.DIGEST
    tree, = [t for t in json.loads(raw)["instructions"] if t["name"] == "A64"]
    rows = list(arm.inventory(tree))
    assert len(rows) == 4349
    samples = [list(arm.probes("A64", n)) for _, n in rows]
    verified = arm.oracle("A64", dict.fromkeys(w for group in samples for w in group))
    arm.oracle23(Path(llc).parent, "A64", rows, samples, verified)
    words = arm.corroborated("A64", rows, samples, verified)
    assert len(words) == 46379
    return words, rows


def check(source, llc):
    words, _ = verified(source, llc)
    changes = arm.canonical_masks(words)
    for raw, (name, _) in words.items():
        w = int.from_bytes(raw, "little")
        expected = int.from_bytes(changes.get(raw, raw), "little")
        print(f"{w:08x}", "-" if w in arm.UNASSIGNED_PSTATE else f"{expected:08x}", name)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    check(*sys.argv[1:])
