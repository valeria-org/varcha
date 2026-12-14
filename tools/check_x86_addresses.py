"""Read the pinned iced address fixture as text and compare installed binding results."""
from collections import Counter
from dataclasses import replace
import hashlib
from pathlib import Path
import sys
import varcha as v

DIGEST = "fecfd2214e9c2baf8eb76d5e3963b142c3be2bd95fe36023773bc3f91f7b01b1"


def inputs(text):
    names = {reg: v.x86_gpr(index, bits).value
             for bits, bank in [(8, "al"), (16, "ax cx dx bx sp bp si di"),
                                (32, "eax ecx edx ebx esp ebp esi edi"),
                                (64, "rax rcx rdx rbx rsp rbp rsi rdi")]
             for index, reg in enumerate(bank.split())}
    names.update({name: v.x86_segment(index).value
                  for index, name in enumerate("es cs ss ds fs gs".split())})
    names["xmm1"] = v.x86_xmm(1).value
    values = {}
    for pair in text.split():
        name, raw = pair.split("=")
        reg, *lane = name.split(";")
        key = names[reg]
        if lane:
            element, size = map(int, lane)
            key = key, element, size * 8
        values[key] = int(raw, 0)
    return values


def compare(line):
    mode, code, raw, slot, use, element, expected, option, args = map(str.strip, line.split(","))
    p = v.Profile.named(v.Target.X86, f"x86-{mode}")
    if option == "KNC":
        p = v.Profile.named(v.Target.X86, "x86-knc")
    elif option == "MPX":
        p = replace(p, extensions_hi=p.extensions_hi | v.profile_extensions_hi(v.Target.X86)["mpx"])
    elif option:
        raise ValueError(option)
    data = bytes.fromhex(raw)
    i = v.decode(p, data, (1 << (int(mode) - 1)) - 16)
    assert i.available and i.bytes == data, (code, i)
    events = [entry for entry in i.x86_usage().uses if entry.location.kind == v.Kind.MEM]
    address, = [e for e in events if e.slot == int(slot)]
    if int(use) >= 0:
        assert events[int(use)] == address
    values = inputs(args)
    lane = int(element)
    # Three rows supply lane 2 of a 128-bit register of qwords. The
    # callback in iced accepts a synthetic key. Verify rejection first,
    # then compare the supplied arithmetic using the last physical lane.
    synthetic = code == "EVEX_Vpscatterqd_vm64x_k1_xmm" and lane == 2
    if synthetic:
        try:
            address.virtual_address(values, lane)
        except v.VarchaError as e:
            assert e.status == v.Status.OPERAND
        else:
            raise AssertionError("out-of-register VSIB lane accepted")
        reg = v.x86_xmm(1).value
        values[reg, 1, 64] = values.pop((reg, 2, 64))
        lane = 1
    actual = address.virtual_address(values, lane)
    assert actual == int(expected, 0), (code, hex(actual), expected, address, values)
    base = 0 if address.segment is None else values[address.segment]
    assert address.effective_address(values, lane) == (actual - base) % (1 << 64)
    for key in values:
        partial = values.copy()
        del partial[key]
        try:
            address.virtual_address(partial, lane)
        except v.VarchaError as e:
            assert e.status == v.Status.CONTEXT
        else:
            raise AssertionError((code, key, "missing input accepted"))
    return int(mode), len(values), synthetic


def main(path):
    if not __debug__:
        raise SystemExit("use Python with assertions enabled")
    text = Path(path).read_text(encoding="utf-8")
    if hashlib.sha256(text.encode()).hexdigest() != DIGEST:
        raise SystemExit("Expected the pinned iced VirtualAddressTests.txt")
    counts = Counter()
    missing = 0
    remapped = 0
    for line in text.splitlines():
        if line and not line.startswith("#"):
            try:
                mode, n, synthetic = compare(line)
            except Exception:
                print(line, file=sys.stderr)
                raise
            counts[mode] += 1
            missing += n
            remapped += synthetic
    assert counts == {16: 25, 32: 41, 64: 62}
    assert (remapped, missing) == (3, 282)
    print("iced virtual and effective addresses", dict(counts), "remapped lanes", remapped,
          "missing-input checks", missing)


if __name__ == "__main__":
    main(sys.argv[1])
