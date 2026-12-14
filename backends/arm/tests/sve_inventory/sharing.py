"""Independent A64 SVE availability check. Arm's condition tree determines
the required features and LLVM filters the fixed-field seed words.
No product code or generated sources participate in this comparison.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, leaves, run, words


def feature(node):
    if (node["_type"] == "AST.Function" and node["name"] == "IsFeatureImplemented"
            and not node["parameters"] and len(node["arguments"]) == 1
            and node["arguments"][0]["_type"] == "AST.Identifier"):
        return node["arguments"][0]["value"]


def route(leaf):
    node = leaf["condition"]
    guard = None
    if node.get("op") == "&&":
        a, b = node["left"], node["right"]
        node, check = (a, b) if a.get("op") == "||" else (b, a)
        if node.get("op") != "||" or check.get("op") != "!=":
            return None
        field = check["left"]["value"]
        bits = check["right"]["value"].strip("'")
        assert (field, bits) in (("size", "00"), ("Rm", "11111"))
        position, = [part["range"] for part in leaf["encoding"]["values"]
                     if part.get("name") == field]
        assert len(bits) == position["width"]
        guard = (position["start"], (1 << len(bits)) - 1, int(bits, 2))

    # Only an exact single-feature or two-way disjunction belongs here.
    mixed = node["_type"] == "AST.BinaryOp" and node["op"] == "||"
    if mixed and feature(node["right"]) != "FEAT_SME":
        return None
    primary = feature(node["left"] if mixed else node)
    if primary in ("FEAT_SVE", "FEAT_SVE2"):
        return (primary == "FEAT_SVE2", mixed), guard


def encodings(values):
    return ["[" + " ".join(f"0x{b:02x}" for b in w.to_bytes(4, "little")) + "]"
            for w in values]


def profiles(rows):
    # LLVM must either re-emit the original word or issue a rejection for
    # precisely this line. Do not silently drop unexpected diagnostics.
    source = "\n".join(encodings(w for w, *_ in rows)) + "\n"
    for profile, count in (("", 0), ("sve", 8181), ("sve2", 11072), ("sme", 8701), ("sme2", 8701)):
        cmd = ["llvm-mc", "--triple=aarch64", "--disassemble", "--show-encoding"]
        if profile:
            cmd.append("-mattr=+" + profile)
        proc = subprocess.run(cmd, input=source, text=True, capture_output=True)
        invalid = [int(x) - 1 for x in re.findall(
            r"^<stdin>:(\d+):\d+: warning: invalid instruction encoding$", proc.stderr, re.M)]
        assert len(invalid) == proc.stderr.count("warning:") and "error:" not in proc.stderr
        assert proc.returncode == int(bool(invalid)), proc.stderr[:300]
        ok = [int.from_bytes(bytes(int(b, 16) for b in p.split(",")), "little")
              for p in re.findall(r"encoding: \[([^\]]+)\]", proc.stdout)]
        expected = [profile == "sve2" or (profile == "sve" and not second)
                    or (profile in ("sme", "sme2") and shared) for _, _, second, shared in rows]
        assert len(ok) == count
        assert ok == [row[0] for row, good in zip(rows, expected) if good], profile
        assert invalid == [i for i, good in enumerate(expected) if not good], profile


def reassemble(rows):
    # A standalone MOVPRFX does not constrain an unrelated next fixture.
    canonical = {}
    ordinary = {}
    for w, text in rows.items():
        if text.startswith("movprfx"):
            pair, issues = run([text], None)
            assert not issues and len(pair) == 1
            canonical[w] = pair[0][0]
        else:
            ordinary[w] = text
    assert len(canonical) == 24
    assembled, issues = run(ordinary.values(), None)
    assert not issues and len(assembled) == len(ordinary)
    canonical.update((w, entry[0]) for w, entry in zip(ordinary, assembled))
    assert sum(w != encoded for w, encoded in canonical.items()) == 12
    return canonical


def main():
    raw = Path(sys.argv[1]).read_bytes()
    if not __debug__ or hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != DIGEST:
        raise ValueError("use AARCHMRS 2026-03_rel build 751 with Python assertions enabled")
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    a64, = [node for node in json.loads(raw)["instructions"] if node["name"] == "A64"]
    sve, = [node for node in a64["children"] if node["name"] == "sve"]
    catalog = {}
    candidates = {}
    spellings = {}
    for leaf in leaves(sve):
        entry = route(leaf)
        if entry is None:
            continue
        gates, guard = entry
        name = leaf["name"]
        catalog[name] = gates
        names = {node["assembly"]["symbols"][0]["value"].lower()
                 for node in [leaf, *leaf["children"]]}
        spellings[name] = " ".join(sorted(names))
        for w in words(leaf):
            if guard and (w >> guard[0]) & guard[1] == guard[2]:
                continue
            candidates.setdefault(w, []).append((name, names))
    assert Counter(catalog.values()) == {
        (False, True): 549, (True, True): 254, (False, False): 178, (True, False): 23,
    }

    rows, warnings = run(encodings(candidates), None, disassemble=True)
    rejected = {key for index, key in enumerate(candidates) if index in warnings}
    kept = set()
    accepted = {}
    for w, text in rows:
        mnemonic = text.split()[0].split(".")[0].lower()
        if w in rejected:
            continue
        for name, names in candidates[w]:
            if mnemonic in names:
                second, shared = catalog[name]
                kept.add((w, name, int(second), int(shared)))
                accepted[w] = text
    assert len(kept) == len({w for w, *_ in kept}) == 11072
    assert {name for _, name, *_ in kept} == set(catalog)
    fixtures = sorted(kept)
    data = "".join(f"{w:08x} {name} {second} {shared}\n"
                   for w, name, second, shared in fixtures)
    assert hashlib.sha256(data.encode("ascii")).hexdigest() == (
        "1a9d44513a6311f6c55dbd863d1c940032f99dee442a0262db303c170c1cb957")
    profiles(fixtures)
    canonical = reassemble(accepted)
    for w, name, second, shared in fixtures:
        print(f"{w:08x} {name} {second} {shared} {canonical[w]:08x} {spellings[name]}")


if __name__ == "__main__":
    main()
