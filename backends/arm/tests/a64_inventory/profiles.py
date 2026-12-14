"""A64 feature decisions outside the separate SVE and SME inventories.

Inputs are the Arm diagrams and LLVM 23.1.5. Output is a test-only
observation stream. No Varcha implementation is imported.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, leaves, listing23, words
from sve_inventory.later import decisions
from sve_inventory.sharing import feature


def witnesses(source, directory):
    raw = source.read_bytes()
    if not __debug__ or hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != DIGEST:
        raise ValueError("use AARCHMRS 2026-03_rel build 751 with Python assertions enabled")
    a64, = [node for node in json.loads(raw)["instructions"] if node["name"] == "A64"]
    catalog = {}
    candidates = {}
    for group in a64["children"]:
        if group["name"] in ("sve", "sme"):
            continue
        for leaf in leaves(group):
            name = leaf["name"]
            names = {node["assembly"]["symbols"][0]["value"].lower()
                     for node in [leaf, *leaf["children"]]}
            if name.startswith("BFMLAL_asimd"):
                names.update({word + suffix for word in names for suffix in ("b", "t")})
            catalog[name] = (group["name"], feature(leaf["condition"]))
            probes = list(words(leaf))
            if name == "MSR_SI_pstate":
                probes.append(0xD500419F)  # Assigned PAN selector.
            for w in probes:
                candidates.setdefault(w, []).append((name, names))
    assert len(catalog) == 2183 and len(candidates) == 25443
    rows, _ = listing23(directory, list(candidates))
    accepted = {}
    for w, text in rows:
        mnemonic = text.split()[0].split(".")[0].lower()
        for name, names in candidates[w]:
            if mnemonic in names:
                # The Rm == 31 post-index immediate forms follow the
                # corresponding register forms in this pinned database.
                accepted[w] = (name, text, *catalog[name])
    assert {row[0] for row in accepted.values()} == set(catalog)
    assert Counter(row[2] for row in accepted.values()) == {
        "ldst": 10247, "simd_dp": 8706, "dpreg": 1614,
        "control": 1087, "dpimm": 501, "reserved": 12,
    }
    return accepted


def constraint(name, text):
    op = text.split()[0].lower()
    m = re.match(r"^(\w+)\s+(.*?)\s*,\s*\[(\w+)", text)
    if name == "MSR_SI_pstate" and re.match(r"msr\s+s0_", text, re.I):
        return "pstate"
    if not m:
        return None
    data = [x.strip() for x in m[2].split(',')]
    base = m[3]
    # STXR status writes must not overlap any input (including W/X views
    # of one general register, with SP distinct from WZR/XZR).
    def index(reg):
        return reg[1:] if reg[0] in "xw" else reg
    if op in ("stxr", "stxrh", "stxrb", "stlxr", "stlxrh", "stlxrb",
              "stxp", "stlxp", "sttxr", "stltxr"):
        if index(data[0]) in [index(r) for r in [*data[1:], base]]:
            return "exclusive"
    if name.endswith("_128_memop_128") and len(data) == 2 and data[0] == data[1]:
        return "atomic"
    if (op in ("ldp", "ldpsw", "ldnp", "ldtp", "ldtnp", "ldxp", "ldaxp",
               "ldap", "ldapp", "ldiapp") and len(data) == 2 and data[0] == data[1]):
        if op in ("ldp", "ldnp") and data[0][0] in "sdq":
            return "fp-pair"
        return "pair"
    # Allocation tag stores have their own rules, including STGP.
    if op in ("stg", "stzg", "st2g", "stz2g", "stgp"):
        return None
    if ("!" in text or "]," in text) and index(base) in [index(r) for r in data]:
        return "pauth" if op in ("ldraa", "ldrab") else "writeback"
    return None


def main():
    source, compiler = map(Path, sys.argv[1:3])
    # Varcha expresses SMC and DCPS3 structurally without an EL3 switch.
    cpu = "apple-m1" if sys.argv[3:] == ["--mcpu=apple-m1"] else None
    profiles = ["+el3"] if cpu else [flags + ",+el3" for flags in sys.argv[3:]]
    assert len(profiles) == len(set(profiles)) == (1 if cpu else 64)
    accepted = witnesses(source, compiler.parent)
    tags = {w: constraint(name, text) or "regular" for w, (name, text, _, _) in accepted.items()}
    assert Counter(tags.values()) == {
        "regular": 21794, "writeback": 144, "pair": 81, "exclusive": 60,
        "atomic": 36, "fp-pair": 36, "pstate": 10, "pauth": 6,
    }
    raw = dict.fromkeys(sorted(accepted), 0)
    active = raw.copy()
    fallback = Counter()
    for slot, w, text in decisions(compiler, accepted, profiles, cpu=cpu):
        if text == "<unknown>":
            continue
        raw[w] |= 1 << slot
        _, _, _, gate = accepted[w]
        if tags[w] != "regular":
            continue
        # Generic SYSP/MRRS/MSRR and MSR spellings can survive without
        # the named operation. The two pair features are selected only
        # by +all in this matrix. Keep raw and adjusted masks separately.
        if gate in ("FEAT_SYSINSTR128", "FEAT_SYSREG128") and "+all" not in profiles[slot]:
            fallback["system-pair"] += 1
            continue
        if re.match(r"msr\s+s0_", text, re.I):
            fallback["generic-msr"] += 1
            continue
        active[w] |= 1 << slot
    if cpu:
        # Separate negative controls, outside the non-scalable witnesses.
        # PTRUE, ADDHA, SMOPA and the vendor AMXSET are not standard
        # operations on this target. The M1 Max PMCR0 name is absent.
        controls = [0x2518e3e0, 0xc0900000, 0xa0800000, 0x00201220, 0xd539f000]
        observed = {w: " ".join(text.lower().split()) for _, w, text in
                    decisions(compiler, controls, profiles, cpu=cpu)}
        assert observed.pop(0xd539f000) == "mrs x0, s3_1_c15_c0_0"
        assert set(observed.values()) == {"<unknown>"}
        assert fallback == {"generic-msr": 26, "system-pair": 25}
        assert len({accepted[w][0] for w in active if active[w]}) == 1534
        digest = "785b4eae9d893f6fe6ecb9d7b315a1fb302334f702860c0bee544cc15fb96058"
    else:
        assert fallback == {"generic-msr": 1983, "system-pair": 1575}
        assert all(raw.values())
        digest = "f4583aa810de37bc634fb99abf058cecc9969f917a62a063ac84931fb7f02e42"
    data = "".join(f"{w:08x} {accepted[w][0]} {tags[w]} {raw[w]:x} {active[w]:x}\n" for w in raw)
    assert hashlib.sha256(data.encode("ascii")).hexdigest() == digest
    sys.stdout.write(data)


if __name__ == "__main__":
    main()
