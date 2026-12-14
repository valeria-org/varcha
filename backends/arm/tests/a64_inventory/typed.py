"""Inputs for the Rust constructor audit. Requires no Varcha library binary."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
# Import the inventory reader and Python types only. Neither the SDK nor
# the decoder participates in the selection of reference words.
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "bindings/python")]
import check_aarchmrs as arm


def verified(source, llc):
    """Use a live LLVM 23.1.5 llc, or "-" for the recorded spellings."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import inventory
    return inventory.load(source, None if llc == "-" else Path(llc).parent)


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
