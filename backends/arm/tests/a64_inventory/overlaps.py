"""Cross-check constrained transfers against Arm fields and LLVM 21/23.

The reader supplies only reference data. No Varcha library binary or
decoded instruction participates in the selection or repair of operands.
"""
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a64_inventory import profiles, typed
from movprfx.oracle import listing23, run


def control(w, fields, reason, text):
    registers = {name: w >> shift & 31 for name, shift in fields.items()}
    t, n = registers["Rt"], registers["Rn"]
    t2 = registers.get("Rt2")
    distinct = iter(r for r in range(31) if r not in registers.values())

    def change(field):
        shift = fields[field]
        return (registers[field] ^ next(distinct)) << shift

    writeback = "!" in text or "]," in text
    duplicate = t == t2 and text.startswith("ld")
    wb_conflict = n != 31 and writeback and n in (t, t2) and reason != "fp-pair"
    if reason == "exclusive":
        s = registers["Rs"]
        assert s == t or s == t2 or s == n != 31
        return w ^ change("Rs")
    if reason == "atomic":
        assert t == t2 != 31
        return w ^ change("Rt2")
    # A repeated load destination and a writeback overlap may coexist.
    # SIMD destination indices do not alias the integer base.
    if reason in ("pair", "fp-pair"):
        assert duplicate
        w ^= change("Rt2")
    else:
        assert reason in ("pauth", "writeback") and wb_conflict and not duplicate
    if wb_conflict:
        w ^= change("Rn")
    return w


def disassemble21(words):
    return run([" ".join(map(str, w.to_bytes(4, "little"))) for w in words], None, True)


def compare(directory, accepted, reasons, repaired, in_both):
    originals = list(repaired)
    # Warnings disqualify an input from the broad MC21 inventory. A later
    # pass uses LLVM23 for entire records that MC21 does not recognize.
    _, warnings = disassemble21(originals)
    newer = {k for k, w in enumerate(originals) if accepted[w][1].split()[0] in ("ldap", "ldapp")}
    assert len(newer) == 4
    excluded = {k for k, w in enumerate(originals) if w not in in_both}
    assert len(excluded) == 187 and excluded.isdisjoint(newer)
    assert warnings == {k: "potentially undefined instruction encoding" for k in excluded} | {
        k: "invalid instruction encoding" for k in newer}

    # Even the assembler accepts some constrained instructions. Check the
    # bytes in both directions, separately from the architectural decision.
    lines = [accepted[w][1] for w in originals]
    rows, errors = run(lines, directory)
    assert len(errors) == 207 and all(msg.startswith("unpredictable ") for msg in errors.values())
    assert [w for w, _ in rows] == [w for k, w in enumerate(originals) if k not in errors]

    controls = list(repaired.values())
    assert len(set(controls)) == 363
    listing, unknown = listing23(directory, controls)
    assert not unknown
    for original, (w, text) in zip(originals, listing, strict=True):
        name, prior, _, _ = accepted[original]
        assert w == repaired[original] and text.split()[0] == prior.split()[0]
        assert profiles.constraint(name, text) is None
    rows, errors = run([text for _, text in listing], directory)
    assert not errors and [w for w, _ in rows] == controls
    rows, warnings = disassemble21(controls)
    assert warnings == {k: "invalid instruction encoding" for k in newer}
    assert [w for w, _ in rows] == [w for k, w in enumerate(controls) if k not in newer]

    # Repeated registers constrain LSE128/RCW. Either Rt == 31 or Rt2
    # == 31 is a different case, unallocated in these encodings.
    reserved = [w | (31 << shift) for w in originals if reasons[w] == "atomic"
                for shift in (0, 16)]
    assert len(set(reserved)) == 72
    assert listing23(directory, reserved) == ([], dict.fromkeys(range(72), "<unknown>"))
    assert disassemble21(reserved) == ([], dict.fromkeys(range(72), "invalid instruction encoding"))


def check(source, llc):
    words, rows = typed.verified(source, llc)
    accepted = profiles.witnesses(source, llc.parent)
    fields = {leaf["name"]: {v["name"]: v["range"]["start"] for v in leaf["encoding"]["values"]
                             if v.get("name") in ("Rn", "Rt", "Rt2", "Rs")
                             and v["value"]["value"] == "'xxxxx'"}
              for _, leaf in rows}
    reasons = {w: reason for w, (name, text, _, _) in accepted.items()
               if (reason := profiles.constraint(name, text))}
    in_both = {w for w in reasons if w.to_bytes(4, "little") in words}
    assert Counter(reasons[w] for w in in_both) == {
        "writeback": 68, "pair": 12, "exclusive": 60, "atomic": 36, "pstate": 10}
    assert {w for w in reasons if reasons[w] == "pstate"} == typed.arm.UNASSIGNED_PSTATE
    for w in in_both:
        assert words[w.to_bytes(4, "little")][0] == accepted[w][0]
    repaired = {w: control(w, fields[accepted[w][0]], reason, accepted[w][1])
                for w, reason in reasons.items() if reason != "pstate"}
    assert len(repaired) == 363
    both = {w for w in repaired if reasons[w] == "pair" and (w ^ repaired[w]) & (31 << 5)}
    assert len(both) == 22 and len(both & in_both) == 2
    compare(llc.parent, accepted, reasons, repaired, in_both)
    for w in reasons:
        fixed = f"{repaired[w]:08x}" if w in repaired else "-"
        print(f"{w:08x}", fixed, reasons[w], int(w in in_both))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    check(*map(Path, sys.argv[1:]))
