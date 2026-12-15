"""Independent LLVM 21.1.0 implicit-state facts for A64 words.

Reads hexadecimal A64 words from stdin. LLVM MC 21.1.0 names the MCInst
opcode of each word. The TableGen records of the same release supply the
opcode's implicit definitions and uses (NZCV, FPCR, FPMR, FFR), mayLoad,
mayStore and mayRaiseFPException. Prints one line per word:

    word opcode defs uses load store fpexc stream

Lists are comma separated, `-` when empty. Unset TableGen bits print `?`.
`stream` classifies the instruction predicates: `safe` for Advanced SIMD
that LLVM permits in Streaming SVE mode, `sme2p2` for such an instruction
that LLVM's selection patterns permit there only with FEAT_SME2p2
(HasNEONandIsSME2p2StreamingSafe), `neon` for other Advanced SIMD, `fp` for
scalar floating point and `-` otherwise. Words LLVM cannot disassemble
print `- - - - ? ? ? -`. No Varcha code runs.

The installed llvm-mc may be any 21.1 release. On rustbox it is 21.1.8,
while the records come from the llvmorg-21.1.0 sources.

Generate the records once from the LLVM 21.1.0 sources:

    git -C llvm-project archive llvmorg-21.1.0 llvm/include llvm/lib/Target/AArch64 | tar -x -C src
    llvm-tblgen --dump-json -I src/llvm/include -I src/llvm/lib/Target/AArch64 \\
        src/llvm/lib/Target/AArch64/AArch64.td -o aarch64-llvm21.json
"""
import json
from pathlib import Path
import re
import subprocess
import sys

STATE = ("NZCV", "FPCR", "FPMR", "FFR", "FPSR")


def opcodes(words):
    assert "LLVM version 21.1." in subprocess.check_output(["llvm-mc", "--version"], text=True)
    source = "".join("[" + ",".join(f"0x{b:02x}" for b in w.to_bytes(4, "little")) + "]\n"
                     for w in words)
    out = subprocess.run(["llvm-mc", "--disassemble", "--show-encoding", "--show-inst",
                          "--triple=aarch64", "-mattr=+all"],
                         input=source, capture_output=True, text=True)
    found, current = {}, None
    for line in out.stdout.splitlines():
        if m := re.search(r"encoding: \[([^\]]+)\]", line):
            current = int.from_bytes(bytes(int(x, 16) for x in m[1].split(",")), "little")
        elif (m := re.search(r"<MCInst #\d+ (\w+)", line)) and current is not None:
            found[current] = m[1]
            current = None
    return found


def bit(value):
    return "?" if value is None else str(value)


def sme2p2_patterns(data):
    """Instructions that SME2p2-only streaming patterns select."""
    found = set()

    def walk(node):
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict) and node.get("kind") == "dag":
            if node["operator"].get("kind") == "def":
                found.add(node["operator"]["def"])
            for argument, _ in node["args"]:
                walk(argument)

    for name in data["!instanceof"]["Pat"]:
        record = data[name]
        if any(p["def"] == "HasNEONandIsSME2p2StreamingSafe" for p in record["Predicates"]):
            walk(record["ResultInstrs"])
    return found


def main(records):
    data = json.loads(Path(records).read_text(encoding="utf-8"))
    sme2p2 = sme2p2_patterns(data)
    words = [int(line, 16) for line in sys.stdin.read().split()]
    names = opcodes(words)
    for w in words:
        op = names.get(w)
        if op is None:
            print(f"{w:08x} - - - ? ? ? -")
            continue
        r = data[op]
        defs = [d["def"] for d in r.get("Defs", []) if d["def"] in STATE]
        uses = [u["def"] for u in r.get("Uses", []) if u["def"] in STATE]
        predicates = {p["def"] for p in r.get("Predicates", [])}
        safe = "HasNEONandIsStreamingSafe" in predicates
        stream = ("sme2p2" if safe and op in sme2p2 else
                  "safe" if safe else
                  "neon" if "HasNEON" in predicates else
                  "fp" if "HasFPARMv8" in predicates else "-")
        print(f"{w:08x} {op} {','.join(defs) or '-'} {','.join(uses) or '-'} "
              f"{bit(r.get('mayLoad'))} {bit(r.get('mayStore'))} "
              f"{bit(r.get('mayRaiseFPException'))} {stream}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    main(*sys.argv[1:])
