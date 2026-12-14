"""Check Arm's A64 register names and system operation aliases against LLVM 23 and an installed wheel.

Pass the directory containing both 2026-03_rel build 751 JSON files. These
are external test inputs. Neither the files nor LLVM are product dependencies.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

import varcha as v

INSTRUCTIONS = "d4664a2ee00f684dcedee32e30b9891bc8fd962a03ca25d2498dd307a704cbe6"
REGISTERS = "27510f6db0e9df5d42e110116f0a283dbd8d332364c97c428a6eec5935f35a79"
BASES = {"sys": 0xd5080000, "sysl": 0xd5280000, "sysp": 0xd5480000}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(path, digest):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    require(hashlib.sha256(data).hexdigest() == digest, f"Use AARCHMRS 2026-03_rel build 751 for {path}")
    return json.loads(data)


def families(tree):
    for node in tree["children"]:
        if node["_type"] == "Instruction.Instruction":
            parent = node["assembly"]["symbols"][0]["value"].lower()
            if parent in BASES:
                for child in node["children"]:
                    yield child["assembly"]["symbols"][0]["value"].lower(), parent
        else:
            yield from families(node)


def assignments(directory):
    db = load(directory / "Instructions.json", INSTRUCTIONS)
    tree = next(t for t in db["instructions"] if t["name"] == "A64")
    aliases = list(families(tree))
    parents = dict(aliases)
    require(len(aliases) == len(parents) == 23, aliases)
    seen = set()
    for entry in load(directory / "Registers.json", REGISTERS):
        if entry.get("state") != "AArch64":
            continue
        for access in entry["accessors"]:
            if access["_type"] != "Accessors.SystemAccessor":
                continue
            name = access["name"].removeprefix("A64.").lower()
            for item in access["encoding"]:
                fields = item["encodings"]
                if fields.get("op0", {}).get("value") != "'01'" or name in BASES:
                    continue
                op1, crn, crm, op2 = (int(fields[k]["value"].strip("'"), 2)
                                       for k in ("op1", "CRn", "CRm", "op2"))
                key = BASES[parents[name]] | op1 << 16 | crn << 12 | crm << 8 | op2 << 5
                keyword = (item["asmvalue"] or "").lower()
                require(key not in seen, (name, keyword, "duplicate selector"))
                seen.add(key)
                yield key, name, keyword


def registers(name, option):
    if (name in {"gsb", "brb", "gcspushx", "gcspopcx", "gcspopx"} or option == "cdeoi"
            or option.startswith(("iall", "vmall", "all", "paall"))):
        return (31,)
    return (4, 30, 31)


def llvm(llc, lines):
    # File-level assembly only. LLVM returns annotated text with literal bytes.
    source = "".join(f'module asm "{text}"\n' for text in lines)
    cmd = [llc, "-mtriple=aarch64", "-mattr=+all", "-filetype=asm", "--show-mc-encoding", "-o", "-"]
    result = subprocess.run(cmd, text=True, capture_output=True, input=source)
    require(not result.returncode and not result.stderr, result.stderr[:1000])
    rows = []
    for line in result.stdout.splitlines():
        if m := re.search(r"^(.+?)\s+//\s+encoding:\s+\[([^\]]+)\]", line):
            rows.append((" ".join(m[1].split()), bytes(int(x, 0) for x in m[2].split(","))))
    require(len(rows) == len(lines), (len(lines), len(rows)))
    return rows


MODES = {"A64.MRS": "mrs", "A64.MSRregister": "msr",
         "A64.MRRS": "mrrs", "A64.MSRRregister": "msrr"}


def bits(field, width, n):
    if field["_type"] == "Values.EquationValue":
        sl, = field["slice"]
        require(sl["width"] == width, sl)
        return format((n >> sl["start"]) & ((1 << width) - 1), f"0{width}b")
    value = field["value"]
    out = ""
    for item in re.split(r":(?!\d+\])", value):
        if item.startswith("'"):
            out += item.strip("'")
        else:
            m = re.fullmatch(r"[mnp]\[(\d+)(?::(\d+))?\]", item)
            require(m, value)
            hi, lo = int(m[1]), int(m[2] or m[1])
            out += "".join(str(n >> k & 1) for k in range(hi, lo - 1, -1))
    require(len(out) == width and set(out) <= set("01"), value)
    return out


def register_selectors(path):
    names = {}
    counts = Counter()
    for entry in load(path, REGISTERS):
        if entry.get("state") != "AArch64":
            continue
        for access in entry["accessors"]:
            op = MODES.get(access["name"])
            if not op:
                continue
            for field in access["encoding"]:
                enc = field["encodings"]
                if enc.get("op0", {}).get("value") not in {"'10'", "'11'"}:
                    continue
                name = field["asmvalue"].lower()
                if name.startswith("s3_<op1>"):
                    continue
                counts[entry["_type"], op] += 1
                indices = entry.get("indexes", [{"start": 0, "width": 1}])
                for span in indices:
                    for n in range(span["start"], span["start"] + span["width"]):
                        key = "".join(bits(enc[k], width, n) for k, width in (
                            ("op0", 2), ("op1", 3), ("CRn", 4), ("CRm", 4), ("op2", 3)))
                        pair = op, int(key, 2)
                        spelling = re.sub("<[mnp]>", str(n), name)
                        names.setdefault(pair, set()).add(spelling)
    return names, counts


def canonical(names):
    result = {}
    for pair, options in names.items():
        if len(options) == 1:
            result[pair] = next(iter(options))
            continue
        # The architectural index can include state outside the selector.
        # Keep precisely those index bits carried by the instruction.
        require(len(options) in (2, 4), pair)
        by_index = {}
        for spelling in options:
            base, index, suffix = re.fullmatch(r"([a-z2]+?)(\d+)(_el\d+)", spelling).groups()
            by_index[int(index)] = (base, suffix)
        require(len(set(by_index.values())) == 1 and len(by_index) == len(options), options)
        first = min(by_index)
        require(first < 16 and sorted(by_index) == list(range(first, 16*len(options), 16)), options)
        base, suffix = by_index[first]
        result[pair] = f"{base}{first}{suffix}"
    return result


def register_text(pair, name):
    op, key = pair
    sys = name or f"s{key >> 14}_{key >> 11 & 7}_c{key >> 7 & 15}_c{key >> 3 & 15}_{key & 7}"
    regs = "x4, x5" if op in ("mrrs", "msrr") else "x4"
    return f"{op} {regs}, {sys}" if op in ("mrs", "mrrs") else f"{op} {sys}, {regs}"


def check_registers(path, llc):
    names, counts = register_selectors(path)
    require(counts == Counter({("Register", "mrs"): 752, ("Register", "msr"): 628,
                               ("Register", "mrrs"): 12, ("Register", "msrr"): 12,
                               ("RegisterArray", "mrs"): 79, ("RegisterArray", "msr"): 71}), counts)
    require(Counter(map(len, names.values())) == Counter({1: 2065, 2: 448, 4: 256}), "bank aliases")
    choices = canonical(names)
    counts = Counter(op for op, _ in choices)
    require(counts == Counter(mrs=1501, msr=1248, mrrs=10, msrr=10), counts)
    p = v.Profile(v.Target.ARM, 64, extensions=v.profile_extensions(v.Target.ARM)["sysreg128"])
    # All fields in both directions. Check unassigned selectors for stray
    # names too, including the much smaller set for double transfers.
    for key in range(0x8000, 0x10000):
        for op, read in (("mrs", True), ("msr", False)):
            reg = v.ArmSystemRegister.from_id(key, read=read, profile=p)
            require(reg.name == choices.get((op, key)), (op, reg))
        require(reg.pair_name == choices.get(("mrrs", key)) == choices.get(("msrr", key)), reg)
    base = {"mrs": 0xd5200000, "msr": 0xd5000000, "mrrs": 0xd5600000, "msrr": 0xd5400000}
    texts, expected = [], []
    for pair, name in choices.items():
        op, key = pair
        read = op in ("mrs", "mrrs")
        r = v.ArmSystemRegister.from_name(p, name.upper(), read=read)
        require(r.id == key and r.name == name, (op, key, name, r))
        raw = (base[op] | key << 5 | 4).to_bytes(4, "little")
        i = v.decode(p, raw)
        rebuilt = v.arm_system64_make(p, i.code, *i.operands)
        require(i.available and raw == i.replay() == i.encode() == rebuilt.encode(), (pair, name, i))
        require(rebuilt.operands == i.operands and rebuilt.effects == i.effects, (pair, i))
        numeric = i.render(aliases=False).text
        named = i.format()
        require(named == register_text(pair, name) and numeric == register_text(pair, None),
                (name, named, numeric))
        # LLVM 23.1.5 predates the TPMIN/TPMAX names. Check its actual
        # spelling on the numeric word, and use that spelling for a second
        # assembly only where LLVM recognizes the same assigned name.
        tp = re.fullmatch(r"tp(min|max)([01])(_el\d+)", name)
        printed = named
        if tp:
            printed = numeric if tp[2] == "1" else register_text(
                pair, "tpcr" + ("0" if tp[1] == "min" else "1") + tp[3])
        elif name == "trcextinselr0":
            printed = register_text(pair, "trcextinselr")
        texts.append(numeric)
        expected.append((raw, printed))
        if not tp:
            texts.append(named)
            expected.append((raw, printed))
    require(len(texts) == 5506, len(texts))
    for src, (raw, want), (shown, actual) in zip(texts, expected, llvm(llc, texts), strict=True):
        require(raw == actual and shown.lower() == want, (src, want, shown, actual.hex()))
    print(f"A64 system registers {len(set(k for op, k in choices))} selectors, {counts}, "
          f"{len(texts)} LLVM assemblies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("llc", type=Path)
    args = parser.parse_args()
    require("LLVM version 23.1.5" in subprocess.check_output([args.llc, "--version"], text=True),
            "Use LLVM 23.1.5 for this comparison")
    p = v.Profile(v.Target.ARM, 64, extensions=v.profile_extensions(v.Target.ARM)["sysinstr128"])
    check_registers(args.directory / "Registers.json", args.llc)
    catalog = v.arm_system_operations()
    rows = list(assignments(args.directory))
    require(len(rows) == 444 and set(catalog) == {key for key, _, _ in rows}, "selector coverage")
    lines, expected = [], []
    for key, name, option in rows:
        op = catalog[key]
        require((name, option) == (op.name, op.keyword), (name, option, op))
        for rt in registers(name, option):
            raw = (key | rt).to_bytes(4, "little")
            i = v.decode(p, raw)
            made = op.make(p, rt)
            base = v.arm_system64_make(p, i.code, *i.operands)
            for view in (i, made, base):
                require(view.arm_system_op() == op and view.encode() == raw
                        and view.effects == i.effects and view.operands == i.operands, (op, rt))
            for aliases in (True, False):
                text = i.render(aliases=aliases).text
                lines.append(text)
                expected.append((raw, text if aliases else None))
    outputs = llvm(args.llc, lines)
    for (raw, preferred), (shown, encoded), source in zip(expected, outputs, lines):
        require(raw == encoded and (preferred is None or preferred == shown),
                (source, raw.hex(), shown, encoded.hex()))
    counts = Counter(name for _, name, _ in rows)
    print(f"A64 system operations {len(counts)} aliases, {len(rows)} selectors, "
          f"{len(lines) // 2} words, {len(outputs)} LLVM assemblies")


if __name__ == "__main__":
    main()
