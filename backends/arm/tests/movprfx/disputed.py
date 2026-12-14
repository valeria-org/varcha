"""Independent GNU as and VIXL checks for A64 MOVPRFX disagreements in MOVPRFX.md."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

import oracle

KEYS = {"cpy_z_o_i_": 168, "fcvtnt_z8_mz2_s2b": 154, "revd_z_p_z_m": 168}


def check_gas(assembler, cases, lines):
    version = subprocess.check_output([assembler, "--version"], text=True)
    assert "GNU assembler" in version and "2.45.1.20251203" in version
    extra_lines, extra_words = oracle.fcvtnt_pairs(None)
    start = len(lines)
    lines = lines + extra_lines
    with tempfile.TemporaryDirectory() as temp:
        command = [assembler, "-march=armv9.5-a+sve2+fp8", "-al", "-o", Path(temp)/"pair.o"]
        result = subprocess.run(command, input="\n".join(lines)+"\n", text=True, capture_output=True)
        assert result.returncode == 0, result.stderr[:1000]
    listing = re.findall(r"^ *(\d+) ([0-9a-f]+) ([0-9A-F]{8})\s", result.stdout, re.M)
    raw = []
    for i, (n, addr, hexbytes) in enumerate(listing):
        assert int(n) == i+1 and int(addr, 16) == i*4
        raw.append(int.from_bytes(bytes.fromhex(hexbytes), "little"))
    assert len(raw) == len(lines)
    warnings = {}
    for location, message in re.findall(r"^.*?:(\d+): Warning: (.*?) -- ", result.stderr, re.M):
        n = int(location)
        assert n % 2 == 0 and n//2-1 not in warnings
        warnings[n//2-1] = message
    assert len(warnings) == result.stderr.count("Warning:")
    assert raw[start:] == extra_words
    for n in range(start//2, len(lines)//2):
        assert warnings[n] == "SVE `movprfx' compatible instruction expected"
    print("GNU as warned for all 512 paired-source FCVTNT encodings")
    counts = Counter()
    digest = hashlib.sha256()
    for i, (key, prefix, head, text, tail, llvm) in enumerate(cases):
        assert raw[2*i:2*i+2] == [head, tail]
        gas = warnings.get(i, "ok")
        counts[key, llvm, gas] += 1
        digest.update(f"{key} {tail:08x} {head:08x} {llvm} {gas}\n".encode())
    assert digest.hexdigest() == "2587962eb6b95b4bfa6dcbaa180a7056e59ab42c9cda45e433eff377947143ca"
    print(*sorted(counts.items()), sep="\n")


def check_vixl(exe, cases):
    cpy = [(head, tail, llvm) for key, _, head, _, tail, llvm in cases if key == "cpy_z_o_i_"]
    source = "".join(f"{head:x} {tail:x}\n" for head, tail, _ in cpy)
    rows = subprocess.check_output([exe], input=source, text=True).splitlines()
    for (_, _, llvm), row in zip(cpy, rows, strict=True):
        # Flip just bit 14 for the merging control. LLVM accepts the same
        # prefix combinations for both policies. VIXL distinguishes them.
        assert row == ("0 1" if llvm == "ok" else "0 0"), row
    assert Counter(rows) == {"0 1": 26, "0 0": 142}
    print("VIXL rejected all 168 zeroing CPY pairs and accepted 26 merging controls")


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instructions", type=Path)
    parser.add_argument("--gas", type=Path, help="path to GNU as 2.45.1.20251203")
    parser.add_argument("--vixl", type=Path, help="path to the vixl.cpp test executable")
    args = parser.parse_args()
    if not (args.gas or args.vixl):
        parser.error("Pass --gas or --vixl or both")
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    words = oracle.witnesses(args.instructions, None)
    pairs = [(key, word, prefix, text) for word, (key, text) in words.items() if key in KEYS
             for prefix in oracle.probes(word, text)]
    assert Counter(row[0] for row in pairs) == KEYS
    lines = [text for _, _, prefix, tail in pairs for text in (prefix, tail)]
    assembled, errors = oracle.run(lines, None)
    assert all(location % 2 == 1 for location in errors)
    rows = iter(assembled)
    cases = []
    for index, (key, word, prefix, text) in enumerate(pairs):
        head, mnemonic = next(rows)
        assert mnemonic.startswith("movprfx")
        dc = errors.get(2*index+1)
        if not dc:
            assert next(rows)[0] == word
        cases.append((key, prefix, head, text, word, oracle.reason(dc) if dc else "ok"))
    assert next(rows, None) is None

    if args.gas:
        check_gas(args.gas, cases, lines)
    if args.vixl:
        check_vixl(args.vixl, cases)


if __name__ == "__main__":
    main()
