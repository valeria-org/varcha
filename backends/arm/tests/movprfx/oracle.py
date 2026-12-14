"""Read the pinned AARCHMRS database and ask LLVM MC about instruction pairs.

Invoked by tests/movprfx_inventory.rs. No Varcha library, build script or
instruction implementation participates in the reference checks.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

DIGEST = "d4664a2ee00f684dcedee32e30b9891bc8fd962a03ca25d2498dd307a704cbe6"
# Same A64 register and immediate patterns as tools/check_aarchmrs.py.
SEEDS = (0xE0020420, 0xE0031842, 0xE0A569AC, 0xEFFFDEF7, 0xE0000000, 0xE15632B1,
         0xE5A59A5A, 0xEAAAA555, 0x36DB6DB6, 0x24924924, 0x92492492, 0xFFFFFFFF)
MC = ["llvm-mc", "--triple=aarch64", "-mattr=+all", "--show-encoding"]


def leaves(node):
    if node["_type"] == "Instruction.Instruction":
        yield node
    else:
        for child in node["children"]:
            yield from leaves(child)


def words(leaf):
    fixed = variable = 0
    for part in leaf["encoding"]["values"]:
        pattern = part["value"]["value"].strip("'")
        start = part["range"]["start"]
        assert part["range"]["width"] == len(pattern)
        fixed |= int(pattern.replace("x", "0"), 2) << start
        variable |= int(pattern.replace("1", "0").replace("x", "1"), 2) << start
    return dict.fromkeys(fixed | (variable & seed) for seed in SEEDS)


TRIPLE = "aarch64-unknown-linux-gnu"


def backend(directory):
    return [directory / "llc", "-mtriple=" + TRIPLE, "--mattr=+all", "-o", "-"]


def listing23(directory, words):
    # Use an object so each .inst is decoded at its own four-byte boundary.
    def invoke(cmd, data):
        proc = subprocess.run(cmd, input=data, capture_output=True)
        assert not proc.returncode and not proc.stderr, proc.stderr[:500]
        return proc.stdout

    ir = "".join(f'module asm ".inst 0x{word:08x}"\n' for word in words)
    obj = invoke([*backend(directory), "-filetype=obj"], ir.encode())
    listing = invoke([directory / "llvm-objdump", "-d", "-z", "--triple=" + TRIPLE,
                      "--mattr=+all", "--no-print-imm-hex", "-"], obj)
    entries = re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(.+)$", listing.decode(), re.M)
    rows = []
    diagnostics = {}
    for index, (word, entry) in enumerate(zip(words, entries, strict=True)):
        addr, raw, line = entry
        assert int(addr, 16) == index * 4 and int(raw, 16) == word
        if line == "<unknown>":
            diagnostics[index] = line
        else:
            rows.append((word, line))
    return rows, diagnostics


def run(lines, llvm23, disassemble=False):
    if llvm23:
        assert not disassemble
        cmd = [*backend(llvm23), "-filetype=asm", "--show-mc-encoding"]
        source = "".join(f'module asm "{line}"\n' for line in lines)
    else:
        cmd = MC + (["--disassemble"] if disassemble else [])
        source = "\n".join(lines) + "\n"
    proc = subprocess.run(cmd, input=source, text=True, capture_output=True)
    diagnostics = {}
    for location, kind, message in re.findall(
            r"^<(?:stdin|inline asm)>:(\d+):\d+: (error|warning): (.+)$", proc.stderr, re.M):
        assert kind == ("warning" if disassemble else "error"), message
        diagnostics[int(location)-1] = message
    assert proc.returncode in (0, 1) and (not proc.returncode or diagnostics), proc.stderr[:500]
    rows = []
    for line in proc.stdout.splitlines():
        if "encoding: [" in line:
            text, raw = line.split("encoding: [")
            word = int.from_bytes(bytes(int(b, 16) for b in raw.split("]")[0].split(",")), "little")
            rows.append((word, text.split("//")[0].strip()))
    return rows, diagnostics


def witnesses(path, llvm23):
    raw = Path(path).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    db = json.loads(raw)
    a64, = [t for t in db["instructions"] if t["name"] == "A64"]
    sve, = [n for n in a64["children"] if n["name"] == "sve"]
    records = list(leaves(sve))
    assert len(records) == 1328
    allowed = {}
    for leaf in records:
        names = {node["assembly"]["symbols"][0]["value"].lower()
                 for node in [leaf, *leaf["children"]]}
        for w in words(leaf):
            allowed.setdefault(w, []).append((leaf["name"], names))
    if llvm23:
        rows, warnings = listing23(llvm23, allowed)
    else:
        lines = ["[" + " ".join(f"0x{b:02x}" for b in w.to_bytes(4, "little")) + "]"
                 for w in allowed]
        rows, warnings = run(lines, None, disassemble=True)
    rejected = {key for index, key in enumerate(allowed) if index in warnings}
    accepted = {}
    for word, text in rows:
        mnemonic = text.split()[0].split(".")[0].lower()
        if word in rejected or mnemonic == "movprfx":
            continue
        for name, names in allowed.get(word, []):
            if mnemonic in names:
                accepted[word] = (name, text)
                break
    # Require exact reassembly before asking for pair diagnostics.
    rebuilt, errors = run([text for _, text in accepted.values()], llvm23)
    assert not errors, list(errors.items())[:5]
    assert len(rebuilt) == len(accepted)
    kept = {w: item for (v, _), (w, item) in zip(rebuilt, accepted.items()) if v == w}
    skipped = Counter(accepted[w][0] for w in accepted if w not in kept)
    print("Non-canonical LLVM spellings", skipped, file=sys.stderr)
    return kept


def probes(word, text):
    dst = word & 31
    yield f"movprfx z{dst}, z14"
    yield f"movprfx z{dst ^ 1}, z14"
    if re.search(r"\bz\d+\.", text):
        pg = re.search(r"\bp(\d+)(?:/|,)", text)
        pg = (int(pg[1]) & 7) if pg else 0
        for suffix in "bhsd":
            for policy in ("z", "m"):
                yield f"movprfx z{dst}.{suffix}, p{pg}/{policy}, z14.{suffix}"
            yield f"movprfx z{dst}.{suffix}, p{pg^1}/z, z14.{suffix}"


def reason(message):
    assert "unpredictable" in message and "movprfx" in message, message
    for keyword, category in [
            ("replacing movprfx", "follower"), ("different destination", "destination"),
            ("non-destructive", "overlap"), ("using unpredicated", "plain"),
            ("different general predicate", "predicate"), ("different element size", "size")]:
        if keyword in message:
            return category
    raise AssertionError(message)


def reviewed(name, word, head, diagnostic):
    # Keep LLVM's diagnostic intact in the fourth column. Apply the Arm
    # constraints from MOVPRFX.md independently in the fifth column.
    if name == "cpy_z_o_i_":
        assert not word & (1 << 14)
        return "follower"
    if name == "fcvtnt_z8_mz2_s2b":
        # DDI 0487M.d C3.9.10 and C8.2.176. Derive the entire
        # classification from the bits, independently of LLVM.
        assert word & 0xfffffc20 == 0x650a3c00
        if head & 31 != word & 31:
            return "destination"
        if not head & 0x00200000:
            return "plain"
        source = (word >> 6 & 15) * 2
        if word & 31 in (source, source + 1):
            return "overlap"
        return "follower"
    return diagnostic


def fcvtnt_pairs(llvm23):
    """Check all paired-source encodings outside the sampled digest."""
    lines = []
    words = []
    for n in range(0, 32, 2):
        for d in range(32):
            lines.extend([f"movprfx z{d}, z7", f"fcvtnt z{d}.b, {{z{n}.s, z{n+1}.s}}"])
            words.extend([0x0420bce0 | d, 0x650a3c00 | n << 5 | d])
    rows, errors = run(lines, llvm23)
    assert not errors and [w for w, _ in rows] == words
    outcomes = Counter(reviewed("fcvtnt_z8_mz2_s2b", tail, head, "ok")
                       for head, tail in zip(words[::2], words[1::2], strict=True))
    assert outcomes == {"overlap": 32, "follower": 480}
    return lines, words


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instructions", type=Path)
    parser.add_argument("--llvm23-bin", type=Path)
    args = parser.parse_args()
    llvm23 = args.llvm23_bin
    if llvm23:
        for tool in ("llc", "llvm-objdump"):
            version = subprocess.check_output([llvm23 / tool, "--version"], text=True)
            assert "LLVM version 23.1.5" in version
    else:
        assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    fcvtnt_pairs(llvm23)
    accepted = witnesses(args.instructions, llvm23)
    cases = [(w, key, prefix, text) for w, (key, text) in accepted.items()
             for prefix in probes(w, text)]
    digest = hashlib.sha256()
    counts = Counter()
    for base in range(0, len(cases), 2048):
        batch = cases[base:base+2048]
        result, diagnostics = run([line for _, _, p, s in batch for line in (p, s)], llvm23)
        assert all(k % 2 == 1 for k in diagnostics)
        output = iter(result)
        for i, (word, key, _, _) in enumerate(batch):
            head, asm = next(output)
            assert asm.startswith("movprfx")
            category = "ok"
            if 2*i+1 in diagnostics:
                category = reason(diagnostics[2*i+1])
            else:
                assert next(output)[0] == word
            counts[category] += 1
            row = f"{key} {word:08x} {head:08x} {category}"
            digest.update((row + "\n").encode())
            print(row, reviewed(key, word, head, category))
        assert next(output, None) is None
    # Pin only the independent LLVM output, before reviewing disagreements.
    expected = ("2e8f47fbbacefdd523c43952a62342eb01ed23a0298d7f8f99cc6ae55cf49a37" if llvm23
                else "8cf78c2e47b199ac43e85677a8303681297318eac64af3c9c14329b12ec8487c")
    assert digest.hexdigest() == expected
    print(len(accepted), "words", len(cases), "pairs", counts, file=sys.stderr)


if __name__ == "__main__":
    main()
