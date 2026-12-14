"""Offline x87 FSW cross-check with Intel XED 65b44abb. See INSTRUCTION-INFO.md."""
from collections import Counter
import hashlib
from pathlib import Path
import re
import sys

from varcha import Profile, Target, X87C1Source, X87Condition, decode


DIGEST = "44a31f98153312d14d1733af4716bf3c18225cba67d17d0f02cd8ca534303516"
CODES = (0x100, 0x200, 0x400, 0x4000)
LEGACY = {"FENI8087_NOP", "FDISI8087_NOP", "FSETPM287_NOP"}


def cases(tokens):
    opcode = int(tokens[0], 16)
    modes = [int(t[4:]) for t in tokens if t.startswith("mode")] or [16, 32, 64]
    if opcode == 0x9b:
        assert len(tokens) == 1
        for mode in modes:
            yield mode, bytes([opcode])
        return
    reg = int(tokens[3][4:-1], 2)
    assert tokens[3].startswith("REG[0b")
    register = tokens[2] == "MOD=3"
    assert tokens[2] in ("MOD=3", "MOD!=3")
    if tokens[4] == "RM[nnn]":
        rms = range(8) if register else [0]
    else:
        assert register and tokens[4].startswith("RM[0b")
        rms = [int(tokens[4][3:-1], 2)]
    # One direct base per memory form. State and environment widths have
    # their own patterns with explicit mode and operand-size constraints.
    prefix = b"\x66" if "66_prefix" in tokens else b"\x48" if "rexw_prefix" in tokens else b""
    for mode in modes:
        for rm in rms:
            yield mode, prefix + bytes([opcode, (0xc0 if register else 0) | reg << 3 | rm])


def verify(path):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("expected Intel XED 65b44abb datafiles/xed-isa.txt")
    profiles = {m: Profile.named(Target.X86, f"x86-{m}") for m in (16, 32, 64)}
    covered = set()
    counts = Counter()
    seen = set()
    for block in re.findall(r"(?ms)^\{\n(.*?)^\}", data.decode()):
        patterns = re.findall(r"(?m)^PATTERN\s*:\s*(0x(?:D[89A-F]|9B)(?: .*)?)$", block)
        if not patterns:
            continue
        name = re.search(r"(?m)^ICLASS\s*:\s*(\S+)", block)[1]
        write = undefined = 0
        for num, effect in re.findall(r"\bfc([0-3])-(\w+)", block):
            assert effect in ("mod", "u")
            if effect == "mod":
                write |= CODES[int(num)]
            else:
                undefined |= CODES[int(num)]
        for pattern in patterns:
            counts["patterns"] += 1
            for mode, raw in cases(pattern.split()):
                key = mode, raw
                assert key not in seen
                seen.add(key)
                ins = decode(profiles[mode], raw)
                assert ins.available and ins.bytes == raw
                info = ins.x87_condition()
                if name in LEGACY:
                    assert info is None and not (write | undefined)
                    counts["unclassified"] += 1
                    continue
                assert ins.mnemonic == ("wait" if name == "FWAIT" else name.lower()), (key, name, ins.mnemonic)
                assert info is not None, key
                assert not info.written & info.cleared
                assert not info.if_complete & ~info.written
                assert not info.undefined & (info.written | info.cleared)
                if name == "FNOP":
                    assert not (write | undefined)
                    assert info == X87Condition(0, 0, 0, 0x4700, 0, X87C1Source.NONE)
                    counts["fnop"] += 1
                else:
                    # XED's mod includes fixed clears. It does not expose
                    # the status-word reads compared against iced separately.
                    assert (info.written | info.cleared, info.undefined) == (write, undefined), (key, name, info)
                    counts["same"] += 1
                covered.add(name)
    assert counts == {"patterns": 169, "same": 1447, "fnop": 3, "unclassified": 9}, counts
    assert (len(covered), len(seen)) == (89, 1459)
    print(dict(counts), "classified operation names", len(covered), "cases", len(seen))


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
