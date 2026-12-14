"""Build an independent x86 instruction inventory from LLVM's TableGen records.

Reference data only. Nothing here enters product source. See
backends/x86/LLVM-INVENTORY.md for the procedure and the results.

1. Dump the X86 records of the LLVM release that matches the installed
   llvm-mc, for example LLVM 21.1.0:

       git -C llvm-project archive llvmorg-21.1.0 llvm/include/llvm llvm/lib/Target/X86 \\
           | tar -x -C target/llvm/src21 --wildcards '*.td'
       llvm-tblgen -dump-json -I target/llvm/src21/llvm/include \\
           -I target/llvm/src21/llvm/lib/Target/X86 \\
           target/llvm/src21/llvm/lib/Target/X86/X86.td -o target/llvm/x86-21.json

2. Run this script. For every instruction record that LLVM's disassembler
   accepts it writes Intel-syntax candidates from the record's AsmString
   and operand types, assembles them with llvm-mc --show-encoding
   --show-inst, keeps the first candidate whose MCInst is the record
   itself, and disassembles those bytes again to obtain LLVM's own
   Intel listing and MCInst. The result is one TSV row per record and mode.

       python tools/llvm_x86_inventory.py target/llvm/x86-21.json \\
           --llvm-mc C:/LLVM21/bin/llvm-mc.exe --out target/llvm/inventory.tsv

3. Compare Varcha with benchmarks/comparison/src/bin/check_llvm_x86.rs.
"""

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

GPR = {
    8: ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"],
    16: ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"],
    32: ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"],
    64: ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"],
}
# Operand order: avoid the stack pointer and keep base and index registers free.
LOW_GPR = [1, 2, 6, 7, 3, 0]
HIGH_GPR = [17, 18, 22, 23, 19, 16]


def gpr(n, bits):
    if n < 8:
        return GPR[bits][n]
    return f"r{n}" + {8: "b", 16: "w", 32: "d", 64: ""}[bits]


REG_CLASS = {
    "GR8": ("gpr", 8), "GR16": ("gpr", 16), "GR32": ("gpr", 32), "GR64": ("gpr", 64),
    "GR32orGR64": ("gpr", 32), "GR16orGR32orGR64": ("gpr", 32),
    "VR64": ("mm", 0), "VR128": ("xmm", 0), "VR128X": ("xmm", 1), "FR32": ("xmm", 0),
    "FR64": ("xmm", 0), "FR16X": ("xmm", 1), "FR32X": ("xmm", 1), "FR64X": ("xmm", 1),
    "VR256": ("ymm", 0), "VR256X": ("ymm", 1), "VR512": ("zmm", 1),
    "TILE": ("tmm", 0), "TILEPair": ("tmmpair", 0),
}
MEM_SIZE = {
    "i8mem": "byte", "i16mem": "word", "i32mem": "dword", "i64mem": "qword",
    "i128mem": "xmmword", "i256mem": "ymmword", "i512mem": "zmmword", "f16mem": "word",
    "f32mem": "dword", "f64mem": "qword", "f80mem": "tbyte", "f128mem": "xmmword",
    "f256mem": "ymmword", "f512mem": "zmmword", "ssmem": "dword", "sdmem": "qword",
    "shmem": "word", "anymem": None, "opaquemem": None, "lea64mem": None,
    "lea64_32mem": None, "sibmem": None, "i512mem_GR16": "zmmword",
    "i512mem_GR32": "zmmword", "i512mem_GR64": "zmmword",
}
VSIB = {
    "vx32mem": ("dword", "xmm"), "vx64mem": ("qword", "xmm"), "vy32mem": ("dword", "ymm"),
    "vy64mem": ("qword", "ymm"), "vx32xmem": ("dword", "xmm"), "vx64xmem": ("qword", "xmm"),
    "vy32xmem": ("dword", "ymm"), "vy64xmem": ("qword", "ymm"), "vz32mem": ("dword", "zmm"),
    "vz64mem": ("qword", "zmm"),
}
IMM = {
    "u8imm": "0x3", "i8imm": "0x5", "i16imm": "0x1234", "i32imm": "0x12345678",
    "i64i32imm": "0x12345678", "i64imm": "0x123456789abcdef0", "i16i8imm": "0x5",
    "i32i8imm": "0x5", "i64i8imm": "0x5", "i16u8imm": "0x5", "i32u8imm": "0x5",
    "i64u8imm": "0x5", "u4imm": "0x2",
}
BRANCH = {"brtarget8", "brtarget16", "brtarget32", "i8imm_brtarget", "i16imm_brtarget",
          "i32imm_brtarget", "i64i32imm_brtarget"}
SIZE_WORDS = {8: "byte", 16: "word", 32: "dword", 64: "qword"}

AVX512_SUBSETS = [
    ("HasFP16", "FP16"), ("HasBF16", "BF16"), ("HasVP2INTERSECT", "VP2INTERSECT"),
    ("HasVBMI2", "VBMI2"), ("HasVBMI", "VBMI"), ("HasVNNI", "VNNI"), ("HasIFMA", "IFMA"),
    ("HasVPOPCNTDQ", "VPOPCNTDQ"), ("HasBITALG", "BITALG"), ("HasGFNI", "GFNI"),
    ("HasVAES", "VAES"), ("HasVPCLMULQDQ", "VPCLMULQDQ"), ("HasCDI", "CD"),
    ("HasDQI", "DQ"), ("HasBWI", "BW"), ("HasAVX512", "F"),
]
APX_PREDICATES = {"HasNDD", "HasNF", "HasCF", "HasCCMP", "HasPPX", "HasZU", "HasEGPR"}


def defname(v):
    return v["def"] if isinstance(v, dict) else v


def selected(d):
    """Instruction records that LLVM's X86 disassembler tables include."""
    for name in d["!instanceof"]["X86Inst"]:
        r = d[name]
        if r["isPseudo"] or r["isAsmParserOnly"] or defname(r["Form"]) == "Pseudo":
            continue
        if r["isCodeGenOnly"] and not r["ForceDisassemble"]:
            continue
        yield name, r


def classify(name, r):
    preds = {defname(p) for p in r["Predicates"]}
    enc = defname(r["OpEnc"])
    opmap = defname(r["OpMap"])
    explicit = defname(r["explicitOpPrefix"])
    if any(p.startswith("HasAMX") for p in preds):
        return "AMX", ",".join(sorted(p[3:] for p in preds if p.startswith("HasAMX")))
    if preds & {"HasAVX10_2", "HasAVX10_2_512"}:
        return "AVX10.2", "512" if "HasAVX10_2_512" in preds else "VL"
    if (enc == "EncEVEX" and opmap == "T_MAP4") or explicit == "ExplicitREX2" \
            or preds & APX_PREDICATES or name.endswith("_EVEX") or "_NF" in name or name in (
                "JMPABS64i", "PUSHP64r", "POPP64r", "PUSH2", "PUSH2P", "POP2", "POP2P"):
        return "APX", ""
    if enc == "EncEVEX":
        for p, label in AVX512_SUBSETS:
            if p in preds:
                return "AVX-512", label + ("+VL" if "HasVLX" in preds else "")
        # Foundation forms at 128 and 256 bits name only HasVLX.
        return "AVX-512", "F+VL" if "HasVLX" in preds else "other"
    if enc == "EncXOP":
        return "XOP", ""
    if enc == "EncVEX":
        return "VEX", ""
    return "legacy", ""


def intel_variant(s):
    """Select the Intel alternative of each top-level {att|intel} block."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "$" and s[i + 1:i + 2] == "{":
            j = s.index("}", i)
            out.append(s[i:j + 1])
            i = j + 1
        elif c == "\\":
            out.append(s[i + 1])
            i += 2
        elif c == "{":
            depth, parts, j = 0, [[]], i + 1
            while True:
                ch = s[j]
                if ch == "$" and s[j + 1:j + 2] == "{":
                    k = s.index("}", j)
                    parts[-1].append(s[j:k + 1])
                    j = k + 1
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch == "|" and depth == 0:
                    parts.append([])
                    j += 1
                    continue
                parts[-1].append(ch)
                j += 1
            out.append("".join(parts[1]) if len(parts) > 1 else "")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


class Unsupported(Exception):
    pass


def operand_text(kind, mode, high, counters, name):
    abits = 64 if mode == 64 else 32
    if kind in REG_CLASS:
        cls, ext = REG_CLASS[kind]
        n = counters[cls]
        counters[cls] += 1
        if cls == "gpr":
            pool = HIGH_GPR if high else LOW_GPR
            return gpr(pool[n % len(pool)], REG_CLASS[kind][1])
        if cls == "mm":
            return f"mm{n + 1}"
        if cls == "tmm":
            return f"tmm{n + 1}"
        if cls == "tmmpair":
            return f"tmm{2 * (n + 1)}"
        base = 17 if high and ext and mode == 64 else 1
        return f"{cls}{base + n}"
    if kind.startswith("VK"):
        n = counters["k"]
        counters["k"] += 1
        if kind.endswith("Pair"):
            return "k2"
        return f"k{n + 1}" if not kind.endswith("WM") else f"k{n + 2}"
    if kind in MEM_SIZE:
        size = MEM_SIZE[kind]
        bits = 32 if kind in ("lea64_32mem", "i512mem_GR32") else 16 if kind == "i512mem_GR16" else abits
        reg = lambda n: gpr(n, bits)
        address = f"[{reg(3)} + 2*{reg(1)} + 0x40]" if not high or bits != 64 else "[r19 + 2*r17 + 0x40]"
        return f"{size} ptr {address}" if size else address
    if kind in VSIB:
        size, vec = VSIB[kind]
        base = "rbx" if mode == 64 else "ebx"
        index = 25 if high and mode == 64 else 5
        return f"{size} ptr [{base} + 2*{vec}{index} + 0x40]"
    if kind in IMM:
        return IMM[kind]
    if m := re.fullmatch(r"(src|dst)idx(\d+)", kind):
        bits = int(m[2])
        reg = {16: "si", 32: "esi", 64: "rsi"}[abits] if m[1] == "src" else \
            {16: "di", 32: "edi", 64: "rdi"}[abits]
        return f"{SIZE_WORDS[bits]} ptr {'es:' if m[1] == 'dst' else ''}[{reg}]"
    if m := re.fullmatch(r"offset(\d+)_(\d+)", kind):
        address = {16: "0x1234", 32: "0x12345678", 64: "0x123456789abc"}[int(m[1])]
        return f"{SIZE_WORDS[int(m[2])]} ptr [{address}]"
    if kind == "AVX512RC":
        return "{rz-sae}"
    if kind == "cflags":
        return "{dfv=of,cf}"
    if kind == "ccode":
        return "ne"
    if kind == "RSTi":
        return "st(3)"
    if kind == "SEGMENT_REG":
        return "fs"
    if kind == "CONTROL_REG":
        return "cr3"
    if kind == "DEBUG_REG":
        return "dr3"
    if kind in BRANCH:
        raise Unsupported("branch")
    raise Unsupported(f"operand {kind}")


def assembly(r, mode, high):
    text = intel_variant(r["AsmString"])
    ops = {}
    counters = Counter()
    tied = {}
    for c in r["Constraints"].split(","):
        if m := re.fullmatch(r"\s*\$(\w+)\s*=\s*\$(\w+)\s*", c):
            tied[m[1]] = m[2]
    for lst in ("OutOperandList", "InOperandList"):
        for arg in r[lst]["args"]:
            kind, name = defname(arg[0]), arg[1]
            if kind == "variable_ops":
                raise Unsupported("variable operands")
            if name in tied and tied[name] in ops:
                ops[name] = ops[tied[name]]
                continue
            ops[name] = operand_text(kind, mode, high, counters, name)

    def sub(m):
        name = m[1] or m[2]
        if name not in ops:
            raise Unsupported(f"unbound ${name}")
        return ops[name]
    text = re.sub(r"\$\{(\w+)(?::\w+)?\}|\$(\w+)", sub, text)
    text = text.replace("\t", " ").strip()
    return re.sub(r" +", " ", text)


def candidates(name, r, mode):
    enc = defname(r["OpEnc"])
    form = defname(r["Form"])
    prefixes = [""]
    if enc == "EncEVEX":
        prefixes = ["{evex} ", ""]
        if "_NF" in name:
            prefixes = ["{nf} "] + prefixes
    elif enc == "EncVEX":
        prefixes = ["", "{vex} ", "{vex3} "]
    elif enc == "EncNormal" and mode == 64:
        prefixes = ["", "{rex2} "]
    if "_REV" in name or form in ("MRMSrcReg", "MRMDestReg"):
        prefixes += [p + q for p in prefixes for q in ("{load} ", "{store} ")]
    seen = []
    for high in (False, True):
        text = assembly(r, mode, high)
        texts = [text]
        # LLVM prints the count of 8-bit shift-by-one ND forms only as an alias.
        if re.search(r"[rm]1(_NF)?(_ND|_EVEX)?$", name):
            texts.append(text + ", 1")
        for t in texts:
            for p in prefixes:
                line = p + t
                if line not in seen:
                    seen.append(line)
    return seen


def run_mc(mc, triple, lines, extra):
    source = ".intel_syntax noprefix\n" + "".join(f"L{n}:\n{t}\n" for n, t in enumerate(lines))
    p = subprocess.run([mc, f"-triple={triple}", *extra], input=source.encode(),
                       capture_output=True, check=False)
    return p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")


def assemble(mc, triple, lines):
    out, err = run_mc(mc, triple, lines, ["-show-encoding", "-show-inst", "--output-asm-variant=1"])
    result = {}
    current = None
    for line in out.splitlines():
        if m := re.match(r"^L(\d+):", line):
            current = int(m[1])
            result[current] = {}
        elif current is not None and (m := re.search(r"# encoding: \[([^\]]*)\]", line)):
            if "bytes" in result[current]:
                result[current]["extra"] = True
            result[current]["bytes"] = m[1]
        elif current is not None and (m := re.search(r"<MCInst #\d+ (\w+)", line)):
            result[current].setdefault("inst", m[1])
        elif current is not None and "fixup" in line:
            result[current]["fixup"] = True
    return result


def disassemble(mc, triple, items):
    """Decode each byte group with LLVM. A marker group separates the results:
    INT3, or NOP after an INT3 under test."""
    markers = ["NOOP" if b == "0xcc" else "INT3" for b in items]
    text = "".join(f"[{b}]\n[{'0x90' if m == 'NOOP' else '0xcc'}]\n" for b, m in zip(items, markers))
    p = subprocess.run([mc, "--disassemble", f"-triple={triple}", "-show-inst", "-show-encoding",
                        "--output-asm-variant=1", "--print-imm-hex"], input=text.encode(),
                       capture_output=True, check=False)
    results, current = [], []
    lines = p.stdout.decode(errors="replace").splitlines()
    for n, line in enumerate(lines):
        if not line.startswith("\t"):
            continue
        body = line.strip()
        listing = body.split(" # ")[0].replace("\t", " ").strip()
        encoding = re.search(r"# encoding: \[([^\]]*)\]", body)
        size = len(encoding[1].split(",")) if encoding else 0
        inst = re.search(r"<MCInst #\d+ (\w+)", body)
        if not inst and n + 1 < len(lines):
            inst = re.search(r"<MCInst #\d+ (\w+)", lines[n + 1])
        inst = inst[1] if inst else ""
        if len(results) < len(markers) and inst == markers[len(results)]:
            results.append(current)
            current = []
        else:
            current.append((listing, inst, size))
    return results


def opcode_position(b):
    """Return (kind, index of the prefix byte, index of the opcode) or None."""
    i = 0
    while i < len(b) and b[i] in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3):
        i += 1
    if i < len(b) and 0x40 <= b[i] <= 0x4f:
        i += 1
    if i >= len(b):
        return None
    if b[i] == 0x62:
        return "evex", i, i + 4
    if b[i] == 0xc4 or b[i] == 0x8f:
        return "vex3", i, i + 3
    if b[i] == 0xc5:
        return "vex2", i, i + 2
    if b[i] == 0xd5:
        return "rex2", i, i + 2
    if b[i] == 0x0f:
        if i + 1 < len(b) and b[i + 1] in (0x38, 0x3a):
            return "legacy", None, i + 2
        return "legacy", None, i + 1
    return "legacy", None, i


def opcode_value(r):
    return sum(bit << k for k, bit in enumerate(r["Opcode"]))


def mutants(template, r):
    """Patch an assembled template with the record's selector fields."""
    b = bytearray(template)
    pos = opcode_position(b)
    if pos is None:
        return []
    kind, pre, op = pos
    if op >= len(b):
        return []
    b[op] = opcode_value(r)
    form = defname(r["Form"])
    pp = {"PS": 0, "PD": 1, "XS": 2, "XD": 3}.get(defname(r["OpPrefix"]), 0)
    w = r["hasREX_W"]
    if kind == "evex" and defname(r["OpMap"]) != "T_MAP4":
        # P2 holds z, L'L, b, V' and aaa. Map 4 keeps the template's ND and NF.
        ll = 2 if r["hasEVEX_L2"] else 1 if r["hasVEX_L"] else 0
        b[pre + 2] = (b[pre + 2] & 0x7c) | (w << 7) | pp
        b[pre + 3] = (b[pre + 3] & 0x8f) | (ll << 5) | (r["hasEVEX_B"] << 4)
        if not r["hasEVEX_K"]:
            b[pre + 3] &= 0xf8
        if not r["hasEVEX_Z"]:
            b[pre + 3] &= 0x7f
    elif kind == "vex3":
        b[pre + 2] = (b[pre + 2] & 0x78) | (w << 7) | (r["hasVEX_L"] << 2) | pp
    elif kind == "vex2":
        b[pre + 1] = (b[pre + 1] & 0xf8) | (r["hasVEX_L"] << 2) | pp
    out = []
    if op + 1 < len(b) and (m := re.fullmatch(r"MRM([0-7])[rm]", form)):
        b[op + 1] = (b[op + 1] & 0xc7) | (int(m[1]) << 3)
    out.append(bytes(b))
    if op + 1 < len(b) and b[op + 1] >= 0xc0:
        c = bytearray(b)
        mr = c[op + 1]
        c[op + 1] = 0xc0 | ((mr & 7) << 3) | ((mr >> 3) & 7)
        out.append(bytes(c))
    if kind == "evex" and defname(r["OpMap"]) == "T_MAP4":
        # CFCMOV selects its direction with EVEX.NF.
        for m in list(out):
            c = bytearray(m)
            c[pre + 3] ^= 0x04
            out.append(bytes(c))
    return out


def fallback(records, chosen, failed, mc, triple):
    """Derive encodings for records the assembler does not select directly.
    LLVM's own disassembler must decode each candidate as the record."""
    by_name = dict(records)
    hits = {name: bytes.fromhex(h) for name, h in chosen.items()}
    shape = {}
    for name, b in hits.items():
        r = by_name[name]
        key = (defname(r["OpEnc"]), defname(r["OpMap"]), defname(r["Form"]))
        shape.setdefault(key, []).append(name)
    trial = []
    for name in failed:
        r = by_name[name]
        key = (defname(r["OpEnc"]), defname(r["OpMap"]), defname(r["Form"]))
        templates = []
        base = re.sub(r"_REV$", "", name)
        if base in hits:
            templates.append(base)
        forms = [key]
        form = key[2]
        if form.endswith("Reg") or form.endswith("r"):
            forms += [(key[0], key[1], f) for f in ("MRMSrcReg", "MRMDestReg")]
        if form.endswith("Mem") or form.endswith("m"):
            forms += [(key[0], key[1], f) for f in ("MRMSrcMem", "MRMDestMem")]
        vsib = any(defname(a[0]) in VSIB for a in r["InOperandList"]["args"])
        if vsib:
            forms = [k for k in forms] + [None]
        for k in forms:
            if k is None:
                pool = [t for t in hits if defname(by_name[t]["OpEnc"]) == key[0]
                        and defname(by_name[t]["OpMap"]) == key[1]
                        and any(defname(a[0]) in VSIB for a in by_name[t]["InOperandList"]["args"])]
            else:
                pool = shape.get(k, [])
                if vsib:
                    pool = sorted(pool, key=lambda t: not any(
                        defname(a[0]) in VSIB for a in by_name[t]["InOperandList"]["args"]))
            templates += [t for t in pool if t not in templates][:8]
        for t in templates:
            for m in mutants(hits[t], r):
                trial.append((name, m))
    if not trial:
        return {}
    decoded = disassemble(mc, triple, [",".join(f"0x{x:02x}" for x in m) for _, m in trial])
    found = {}
    for (name, m), out in zip(trial, decoded):
        if name not in found and len(out) == 1 and out[0][1] == name and out[0][2] == len(m):
            found[name] = (m.hex(), out[0][0])
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("json", type=Path)
    ap.add_argument("--llvm-mc", default="llvm-mc")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--modes", default="64,32,16")
    ap.add_argument("--xed", help="tools/xed_inventory.c adapter for a third listing; "
                    "check_llvm_x86 needs it for the ledger's exact counts")
    ap.add_argument("--xed-chip", default="ALL", help="XED chip, as in XED-INVENTORY.md")
    args = ap.parse_args()
    d = json.loads(args.json.read_text(encoding="utf-8"))
    records = list(selected(d))
    rows = []
    summary = Counter()
    for mode in map(int, args.modes.split(",")):
        triple = {64: "x86_64", 32: "i686", 16: "i386-unknown-unknown-code16"}[mode]
        work, lines = [], []
        for name, r in records:
            preds = {defname(p) for p in r["Predicates"]}
            if mode == 64 and "Not64BitMode" in preds or mode != 64 and "In64BitMode" in preds:
                continue
            group, subset = classify(name, r)
            kinds = {defname(a[0]) for lst in ("OutOperandList", "InOperandList")
                     for a in r[lst]["args"]}
            # APX, 64-bit registers and REX.W exist only in long mode.
            rex_w = defname(r["OpEnc"]) == "EncNormal" and r["hasREX_W"]
            if mode != 64 and (group == "APX" or "GR64" in kinds or rex_w):
                continue
            try:
                cands = candidates(name, r, mode)
            except Unsupported as e:
                rows.append((name, group, subset, mode, "", "unsupported", str(e), "", "", ""))
                summary[group, "unsupported"] += 1
                continue
            work.append((name, group, subset, len(lines), len(cands)))
            lines.extend(cands)
        assembled = assemble(args.llvm_mc, triple, lines)
        chosen = []
        failed = {}
        for name, group, subset, start, count in work:
            hit = None
            seen = set()
            for k in range(start, start + count):
                a = assembled.get(k, {})
                if "inst" in a:
                    seen.add(a["inst"])
                if a.get("inst") == name and "bytes" in a and not a.get("fixup") and not a.get("extra"):
                    hit = (lines[k], a["bytes"])
                    break
            if hit:
                chosen.append((name, group, subset, hit))
            else:
                status = "selects-other" if seen else "rejected"
                failed[name] = (group, subset, lines[start], status, ",".join(sorted(seen)))
        decoded = disassemble(args.llvm_mc, triple, [h[1] for _, _, _, h in chosen])
        if len(decoded) != len(chosen):
            sys.exit(f"disassembly lost synchronization: {len(decoded)} of {len(chosen)}")
        good = {}
        for (name, group, subset, (line, raw)), out in zip(chosen, decoded):
            hexbytes = "".join(f"{int(b, 16):02x}" for b in raw.split(","))
            listing, inst, size = out[0] if len(out) == 1 else ("", "", 0)
            status = "assembled" if len(out) == 1 and size * 2 == len(hexbytes) else "split"
            if status == "assembled" and inst == name:
                good[name] = hexbytes
            rows.append((name, group, subset, mode, line, status, inst, hexbytes, listing, ""))
            summary[group, status] += 1
        derived = fallback(records, good, failed, args.llvm_mc, triple)
        for name, (group, subset, line, status, seen) in failed.items():
            if name in derived:
                hexbytes, listing = derived[name]
                rows.append((name, group, subset, mode, line, "derived", name, hexbytes, listing,
                             "assembler selects " + (seen or "nothing")))
                summary[group, "derived"] += 1
            else:
                rows.append((name, group, subset, mode, line, status, seen, "", "", ""))
                summary[group, status] += 1
    xed = {}
    if args.xed:
        inputs = sorted({r[7] for r in rows if r[7]})
        p = subprocess.run([args.xed, args.xed_chip], input="".join(f"{h}\n" for h in inputs).encode(),
                           capture_output=True, check=True)
        for line in p.stdout.decode().splitlines():
            m, h, form, _slot, text = line.split("\t")
            xed[int(m), h] = f"{form}\t{text.strip()}"
    with args.out.open("w", encoding="utf-8", newline="\n") as f:
        f.write("record\tgroup\tsubset\tmode\tassembly\tstatus\tllvm_inst\tbytes\tllvm_intel\tnote"
                "\txed_iform\txed_intel\n")
        for row in sorted(rows, key=lambda r: (r[3], r[1], r[0])):
            f.write("\t".join(map(str, row)) + "\t" + xed.get((row[3], row[7]), "\t") + "\n")
    for (group, status), n in sorted(summary.items()):
        print(f"{group}\t{status}\t{n}")


if __name__ == "__main__":
    main()
