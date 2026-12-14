"""Cross-check the other A64 SVE and SME records with LLVM 23.1.5.

This test consumes external AARCHMRS data and LLVM tools. It emits only
test observations. No instruction table or product code is generated.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, TRIPLE, leaves, listing23, words
from sve_inventory.sharing import route


def witnesses(source, directory):
    raw = source.read_bytes()
    if not __debug__ or hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != DIGEST:
        raise ValueError("use AARCHMRS 2026-03_rel build 751 with Python assertions enabled")
    a64, = [node for node in json.loads(raw)["instructions"] if node["name"] == "A64"]
    candidates = {}
    catalog = {}
    for group in a64["children"]:
        if group["name"] not in ("sve", "sme"):
            continue
        for leaf in leaves(group):
            name = leaf["name"]
            # The simple gates and FEXPA have their own profile matrices.
            if group["name"] == "sve" and (route(leaf) or name == "fexpa_z_z_"):
                continue
            catalog[name] = group["name"]
            names = {node["assembly"]["symbols"][0]["value"].lower()
                     for node in [leaf, *leaf["children"]]}
            for w in words(leaf):
                candidates.setdefault(w, []).append((name, names))
    assert Counter(catalog.values()) == {"sme": 838, "sve": 323}
    assert len(candidates) == 13645
    accepted = {}
    rows, _ = listing23(directory, list(candidates))
    for w, text in rows:
        mnemonic = text.split()[0].split(".")[0].lower()
        for name, names in candidates[w]:
            if mnemonic in names:
                assert w not in accepted
                accepted[w] = name
    assert set(accepted.values()) == set(catalog)
    assert Counter(catalog[name] for name in accepted.values()) == {"sme": 9690, "sve": 3665}
    return accepted


def invoke(cmd, data):
    proc = subprocess.run(cmd, input=data, capture_output=True)
    assert proc.returncode == 0 and not proc.stderr, proc.stderr[:500]
    return proc.stdout


def decisions(compiler, names, profiles, *, cpu=None):
    directory = compiler.parent
    objdump = directory / "llvm-objdump"
    for tool in (compiler, objdump):
        assert b"LLVM version 23.1.5" in invoke([tool, "--version"], b"")

    # Reuse the same object for every configuration. Confirm each boundary
    # and word before associating a disassembly decision with a record.
    ordered = sorted(names)
    ir = "".join(f'module asm ".inst 0x{w:08x}"\n' for w in ordered)
    obj = invoke([compiler, "-mtriple=" + TRIPLE, "-mattr=+all", "-filetype=obj",
                  "-o", "-"], ir.encode())
    target = ["--mcpu=" + cpu] if cpu else []
    for slot, profile in enumerate(profiles):
        listing = invoke([objdump, "-d", "-z", "--triple=" + TRIPLE, *target, "--mattr=" + profile,
                          "--no-print-imm-hex", "-"], obj)
        entries = re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.+)$", listing.decode(), re.M)
        for index, (w, entry) in enumerate(zip(ordered, entries, strict=True)):
            addr, raw, text = entry
            assert int(addr, 16) == index * 4 and int(raw, 16) == w
            yield slot, w, text


def main():
    source, compiler = map(Path, sys.argv[1:3])
    profiles = sys.argv[3:]
    assert len(profiles) == len(set(profiles)) == 37
    names = witnesses(source, compiler.parent)
    masks = dict.fromkeys(sorted(names), 0)
    for slot, w, text in decisions(compiler, names, profiles):
        if text != "<unknown>":
            masks[w] |= 1 << slot
    assert all(masks.values())
    data = "".join(f"{w:08x} {names[w]} {mask:x}\n" for w, mask in masks.items())
    assert hashlib.sha256(data.encode("ascii")).hexdigest() == (
        "c06bae19c39d20cab2513b38d61868ca906b2f4268ac3f1f9eda9fd90a46758c")
    sys.stdout.write(data)


if __name__ == "__main__":
    main()
