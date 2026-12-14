"""Validate independent Arm DDI0553B.v C2.4 examples with LLVM MC 21.1.0.

Run with an installed Varcha wheel. The assembly file contains one example per
line with the decimal suffix of C2.4.N. LLVM supplies the reference bytes.
No instruction is executed.
"""
from argparse import ArgumentParser
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
import re
import subprocess

import varcha as v

FIXTURES = Path(__file__).resolve().parents[1] / "backends/arm/tests/fixtures/mainline.txt"
FEATURES = "+mve.fp,+fp64,+fp16,+dsp,+8msecext,+pacbti,+ras,+mp,+cdecp0"
# Complete each test group before the next independently addressed example.
SUFFIXES = {66: ("moveq r3, r6", "moveq r2, r7"),
            **{n: ("vaddt.i8 q0, q1, q2",) for n in (429, 430, 431)}}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def examples():
    rows = []
    for line in FIXTURES.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            n, text = line.split(" ", 1)
            rows.append((int(n), text))
    require(len(rows) == 577 and {n for n, _ in rows} == set(range(1, 494)), "C2.4 coverage")
    return rows


def mc(exe, big, source, disassemble=False):
    target = "thumbeb" if big else "thumb"
    args = [exe, "-triple=" + target + "v8.1m.main", "-mattr=" + FEATURES, "-show-encoding"]
    if disassemble:
        args.append("-disassemble")
    result = subprocess.run(args, text=True, capture_output=True, input="\n".join(source) + "\n")
    require(result.returncode == 0, result.stderr[:1000])
    if disassemble:
        # LLVM warns while disassembling the ESB hint it assembled.
        parts = re.fullmatch(r"<stdin>:(\d+):\d+: warning: potentially undefined instruction encoding\n"
                             r"\[0xaf 0xf3 0x10 0x80\]\n\s*\^\s*", result.stderr)
        require(parts and source[int(parts[1]) - 1] == "[0xaf 0xf3 0x10 0x80]", result.stderr)
    else:
        require(not result.stderr, result.stderr)
    rows = []
    for line in result.stdout.splitlines():
        if m := re.search(r"^(.+?)\s+@\s+encoding:\s+\[([^\]]+)\]", line):
            rows.append((bytes(int(x, 0) for x in m[2].split(",")), " ".join(m[1].split())))
    require(len(rows) == len(source), (len(source), len(rows)))
    return rows


def profile(big):
    options = v.profile_options(v.Target.ARM)
    hi = v.profile_extensions_hi(v.Target.ARM)
    base = v.Profile.named(v.Target.ARM, "t32-mve")
    bits = base.options | options["fp16"] | options["m-fp64"] | options["dsp"]
    ext = hi["m-security"] | hi["m-pacbti"] | hi["v8.1m"] | hi["mve-fp"] | hi["cdecp0"]
    return replace(base, options=bits | (options["big-endian"] if big else 0), extensions_hi=ext)


def expected_text(section, reference):
    # LLVM prints displacements. Each test starts at IP = 0. Both PC and
    # Align(PC, 4) equal 4 for the first instruction of each test group.
    def address(m):
        return hex((int(m[1], 0) + 4) & 0xffff_ffff)

    if section in (6, 8, 19, 20, 26, 31, 103, 240, 492):
        reference = re.sub(r"#(-?\d+)", address, reference)
    elif section in (79, 82, 86, 91, 95, 99):
        reference = re.sub(r"\[pc, #(-?\d+)\]", address, reference)
    elif section == 395:
        prefix, value = reference.split("#")
        reference = prefix + "#" + str(Decimal(value).quantize(Decimal("0.0")))
        require(Decimal(value) == 2, value)
    aliases = {"esb.w": "esb", "isb sy": "isb"}
    return aliases.get(reference, reference)


def check_splits(p, raw, context):
    for length in range(1, len(raw)):
        for final, error in ((False, v.Status.MORE), (True, v.Status.TRUNCATED)):
            d = v.Decoder(p, raw[:length], final_input=final)
            try:
                d.decode()
            except v.VarchaError as e:
                require(e.status == error and d.cursor == v.Cursor(), (context, length, e))
            else:
                raise ValueError((context, "incomplete input accepted", length))


def check(p, n, group, refs):
    data = b"".join(group)
    decoder = v.Decoder(p, data)
    actual = list(decoder)
    require(len(actual) == len(group) and decoder.cursor == v.Cursor(len(data), position=len(data)),
            (decoder.cursor, group))
    for k, (i, raw, ref) in enumerate(zip(actual, group, refs)):
        require(i.available and i.bytes == i.encode() == i.replay() == raw, (raw, i.format()))
        require(i == i.normalized(), (raw, "normalization"))
        # LLVM prints the underlying single-register stack access. The fixture
        # itself assembled the preferred alias into exactly these bytes.
        if not k and n in (145, 148):
            require(i.format() == {145: "pop.w {r8}", 148: "push.w {r10}"}[n], i.format())
            text = i.render(aliases=False).text
        else:
            text = i.format()
        require("".join(text.split()) == "".join(expected_text(n if not k else 0, ref).split()),
                (i.format(), ref))
    check_splits(p, group[0], (n, data.hex()))
    if n == 249:
        # A table branch cannot be relocated without the associated table.
        try:
            v.assemble([v.Block(0x100, tuple(actual))])
        except v.VarchaError as e:
            require(e.status == v.Status.CONTEXT, (n, e))
        else:
            raise ValueError((n, "missing table accepted"))
    else:
        require(v.assemble([v.Block(0, tuple(actual))]).data == data, (n, "identity layout"))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-mc", default="llvm-mc")
    args = parser.parse_args()
    items = examples()
    source = [s for n, ins in items for s in (ins, *SUFFIXES.get(n, ()))]
    le = [raw for raw, _ in mc(args.llvm_mc, False, source)]
    be = [raw for raw, _ in mc(args.llvm_mc, True, source)]
    require(all(b == a[::-1] if len(a) == 2 else b == a[1::-1] + a[3:1:-1]
                for a, b in zip(le, be)), "Thumb halfword order")
    dis = mc(args.llvm_mc, False, ["[" + " ".join(f"0x{x:02x}" for x in raw) + "]"
                                   for raw in le], True)
    require([raw for raw, _ in dis] == le, "LLVM disassembly changed bytes")
    failures = []
    for big, inputs in enumerate([le, be]):
        pos = 0
        p = profile(big)
        seen = set()
        for n, ins in items:
            end = pos + 1 + len(SUFFIXES.get(n, ()))
            group = inputs[pos:end]
            refs = [text for _, text in dis[pos:end]]
            try:
                check(p, n, group, refs)
            except (ValueError, v.VarchaError) as e:
                failures.append((big, n, ins, group[0].hex(), str(e)))
            pos = end
            seen.add(group[0])
        require(len(seen) == len(items) and pos == len(inputs), (len(seen), pos))
    require(not failures, (len(failures), failures[:32]))
    print(f"Arm Mainline 493 sections, {len(items)} distinct examples, {len(le) - len(items)} "
          "predicate members, little-endian disassembly, both byte orders encoded")


if __name__ == "__main__":
    main()
