"""Cross-check redundant 66 on legacy SSE and HRESET against the XED kit.

Feed the same complete inputs to the installed binding and xed_inventory.c.
Compare both orders with an F2/F3-only control, including unassigned selectors.
No bytes are executed.
"""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
from pathlib import Path
import sys

import varcha as v

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_xed_inventory import VECTOR, decoded, defaults, require, xed
sys.path.pop(0)


def cases(mode):
    # Register, direct, disp8, full displacement, absolute or IP-relative,
    # and SIB (when selected by the address size).
    addresses = ["d0", "10", "507f"]
    if mode == 16:
        addresses += ["90feff", "163412"]
    else:
        addresses += ["90feffffff", "1534120000", "548dfc", "142578563412"]
    ops = [0x10, 0x11, 0x14, 0x15, 0x28, 0x29, 0x2e, 0x2f, *range(0x51, 0x63),
           *range(0x64, 0x6e), 0x6f, 0x70, 0x74, 0x75, 0x76, 0x7f, *range(0xd1, 0xd6),
           *range(0xd8, 0xe7), *range(0xe8, 0xf0), *range(0xf1, 0xf7), *range(0xf8, 0xff)]
    for lead in (["0f", "450f", "d585", "d5d5"] if mode == 64 else ["0f"]):
        for op in ops:
            for mr in addresses:
                yield lead + f"{op:02x}" + mr + ("39" if op == 0x70 else "")
    for mr in ["c0", "c1", "f8", "00"]:
        yield "0f3af0" + mr + "01"


def main(args):
    totals = Counter()
    for mode in [16, 32, 64]:
        p = defaults(mode)[0]
        groups = [(rep + body, "66" + rep + body, rep + "66" + body)
                  for body in cases(mode) for rep in ("f2", "f3")]
        samples = (h for group in groups for h in group)
        hits = {h: (name, n, asm) for m, h, name, n, asm in decoded(xed(args, "any", samples))
                if m == mode}
        for base, *orders in groups:
            oracle = hits.get(base)
            if oracle:
                # Match end addresses for RIP-relative operands.
                original = v.decode(p, bytes.fromhex(base), 1)
                require(original.mnemonic == oracle[0].split("_")[0].lower(), (mode, base, oracle))
            for h in orders:
                require(hits.get(h) == oracle, (mode, h, oracle, hits.get(h)))
                wire = bytes.fromhex(h)
                try:
                    i = v.decode(p, wire, 0)
                except v.VarchaError as error:
                    require(not oracle and error.status in (v.Status.UNSUPPORTED, v.Status.INVALID),
                            (mode, h, oracle, error))
                    totals["rejected"] += 1
                    continue
                require(oracle, (mode, h, i.mnemonic))
                expected = replace(original, origin=i.origin, bytes=wire, advance=len(wire),
                                   opcode_offset=original.opcode_offset + 1)
                require(i == expected and i.replay() == wire, (mode, h, oracle, i, expected))
                require(VECTOR.findall(i.format()) == VECTOR.findall(oracle[2]), (mode, h, i.format(), oracle))
                require(i.encode() == original.encode(0), (mode, h, i.format()))
                totals["recognized"] += 1
    require(totals == {"recognized": 2326, "rejected": 11002}, totals)
    print("XED legacy selector orders", totals)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("oracle", type=Path)
    main(parser.parse_args())
