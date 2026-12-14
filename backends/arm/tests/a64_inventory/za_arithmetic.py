"""Independent ZA arithmetic operands from Arm records and LLVM 23.1.5 syntax."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from a64_inventory.typed import verified
from movprfx.oracle import listing23, run


def operands(asm):
    head = re.fullmatch(
        r"(\w+) za\.([hsd])\[w(\d+), (\d+)(?::(\d+))?(?:, vgx([24]))?\], (.+)",
        " ".join(asm.lower().split()),
    )
    assert head, asm
    name, view, w, start, end, vgx, sources = head.groups()
    widths = dict(b=8, h=16, s=32, d=64)
    slices = 1 + int(end or start) - int(start)
    # LLVM prints a pair or wrapping group as a list, other groups as ranges.
    groups = re.findall(r"\{[^}]+\}|z\d+\.[bhsd](?:\[\d+\])?", sources)
    assert len(groups) in (1, 2) and ", ".join(groups) == sources, asm
    letters = set(re.findall(r"z\d+\.([bhsd])", sources))
    letter, = letters

    def registers(group):
        indexes = list(map(int, re.findall(r"z(\d+)\.", group)))
        if "-" in group:
            a, b = indexes
            indexes = list(range(a, b + 1))
        assert len(indexes) in (1, 2, 4)
        assert indexes == [(indexes[0] + n) % 32 for n in range(len(indexes))]
        return indexes

    left = registers(groups[0])
    right = registers(groups[1]) if len(groups) == 2 else []
    lane = re.search(r"\[(\d+)\]$", sources)
    shape = ("indexed" if lane else "group" if len(right) > 1
             else "vector" if right else "unary")
    return (name, widths[view], widths[letter], vgx or 0, shape, slices, len(left),
            len(right), w, start, left[0], right[0] if right else 0, lane[1] if lane else 0)


def check(source, llc):
    words, _ = verified(source, llc)
    cases = {int.from_bytes(raw, "little"): record for raw, (record, _) in words.items()
             if re.fullmatch(r"[a-z0-9]+_za(?:32)?_z(?:8?z8?[ivw]|w)_.+", record)}
    assert len(cases) == 3258 and len(set(cases.values())) == 276
    directory = Path(llc).parent
    listing, unknown = listing23(directory, cases)
    assert not unknown
    # Confirm the reference spelling assembles independently to the original word.
    back, diagnostics = run([line for _, line in listing], directory)
    assert not diagnostics and [w for w, _ in back] == list(cases)
    for word, line in listing:
        fields = operands(line)
        assert cases[word].split("_")[0] == fields[0]
        print(f"{word:08x}", cases[word], *fields)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    check(*sys.argv[1:])
