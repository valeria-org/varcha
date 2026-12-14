"""Reproduce the 46,379 corroborated A64 inventory inputs offline.

LLVM MC 21.1.0 names 45,886 of them directly. The other 493 need LLVM 23.1.5,
which reassembled each listing exactly in the pinned run. llvm23.psv records
those spellings. Pass --llvm23-bin to repeat the live LLVM 23 check instead.
Requires the pinned AARCHMRS Instructions.json and llvm-mc 21.1.0 on PATH.
No Varcha binary participates in selecting the words.

Prints one line per input in inventory order: word, Arm record, LLVM spellings.

With --saved, read a saved list instead, such as the equality oracle's
inventory.txt: one input per line, the word first and the Arm record last.
The list must reproduce the order digest below. Then neither the AARCHMRS
file nor LLVM is needed, and the LLVM spellings column is empty.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "bindings/python")]

# Digest of the "word record" lines below. It pins the order, membership
# and first corroborating record of all 46,379 inputs independently of Varcha.
ORDER = "8b359843deb68ff14d5f89b393e81be60cb03daaef4956461b089304cf63724f"


def recorded():
    lines = (HERE / "llvm23.psv").read_text(encoding="ascii").splitlines()
    assert lines[0] == "word|llvm23"
    found = {}
    for row in lines[1:]:
        word, names = row.split("|")
        found[int(word, 16).to_bytes(4, "little")] = set(names.split(","))
    assert len(found) == 493
    return found


def words(source, llvm23=None):
    return load(source, llvm23)[0]


def load(source, llvm23=None):
    """Return the corroborated inputs and the Arm records in inventory order."""
    import check_aarchmrs as arm
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == arm.DIGEST
    tree, = [t for t in json.loads(raw)["instructions"] if t["name"] == "A64"]
    rows = list(arm.inventory(tree))
    assert len(rows) == 4349
    samples = [list(arm.probes("A64", n)) for _, n in rows]
    verified = arm.oracle("A64", dict.fromkeys(w for group in samples for w in group))
    assert len(arm.corroborated("A64", rows, samples, verified)) == 45886
    if llvm23:
        arm.oracle23(Path(llvm23), "A64", rows, samples, verified)
    else:
        for word, names in recorded().items():
            verified.setdefault(word, set()).update(names)
    chosen = arm.corroborated("A64", rows, samples, verified)
    assert len(chosen) == 46379
    order = hashlib.sha256()
    for word, (name, _) in chosen.items():
        order.update(f"{int.from_bytes(word, 'little'):08x} {name}\n".encode())
    assert order.hexdigest() == ORDER
    return chosen, rows


def saved(path):
    """The inputs of a saved list that reproduces the order digest."""
    chosen, order = {}, hashlib.sha256()
    for line in Path(path).read_text(encoding="ascii").splitlines():
        fields = line.split()
        word, name = int(fields[0], 16), fields[-1]
        order.update(f"{word:08x} {name}\n".encode())
        chosen[word.to_bytes(4, "little")] = (name, set())
    assert len(chosen) == 46379 and order.hexdigest() == ORDER
    return chosen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("aarchmrs", type=Path, nargs="?")
    parser.add_argument("--llvm23-bin", type=Path)
    parser.add_argument("--saved", type=Path)
    args = parser.parse_args()
    chosen = saved(args.saved) if args.saved else words(args.aarchmrs, args.llvm23_bin)
    for raw, (name, llvm) in chosen.items():
        print(f"{int.from_bytes(raw, 'little'):08x} {name} {','.join(sorted(llvm))}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    main()
