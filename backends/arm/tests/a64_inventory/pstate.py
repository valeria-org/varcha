"""Independent A64 PSTATE assignments. See tests/pstate.rs and A64-PROFILES.md."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from movprfx.oracle import DIGEST, leaves, listing23, run, words
from sve_inventory.later import decisions


def masks(leaf):
    fixed = variable = should_be = 0
    for part in leaf["encoding"]["values"]:
        pattern = part["value"]["value"].strip("'")
        start = part["range"]["start"]
        fixed |= int(pattern.replace("x", "0"), 2) << start
        variable |= int(pattern.replace("1", "0").replace("x", "1"), 2) << start
        should_be |= int(part["should_be_mask"]["value"].strip("'"), 2) << start
    return fixed, variable, should_be


def main(source, compiler):
    raw = Path(source).read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == DIGEST
    a64, = [x for x in json.loads(raw)["instructions"] if x["name"] == "A64"]
    records = {x["name"]: x for x in leaves(a64) if x["name"].endswith("_pstate")}
    msr = records.pop("MSR_SI_pstate")
    fixed, variable, sbz = masks(msr)
    assert (fixed, variable, sbz) == (0xd500401f, 0x70fe0, 0)
    flag_forms = {}
    for key, leaf in records.items():
        name = key.split("_")[0].lower()
        code, var, sbz = masks(leaf)
        assert var == 0 and sbz == 0xf00 and code & sbz == 0
        flag_forms[code] = name
    assert flag_forms == {0xd500401f: "cfinv", 0xd500403f: "xaflag", 0xd500405f: "axflag"}

    probes = [fixed | a << 16 | b << 5 | m << 8
              for a in range(8) for b in range(8) for m in range(16)]
    current, unknown = listing23(Path(compiler).parent, probes)
    assert not unknown
    lines = [" ".join(map(str, w.to_bytes(4, "little"))) for w in probes]
    mc, warnings = run(lines, None, disassemble=True)
    assert warnings == {j: "potentially undefined instruction encoding"
                        for j, w in enumerate(probes) if w & ~sbz in flag_forms and w & sbz}
    assert len(warnings) == 45

    # PM and SMSTART/SMSTOP also print on a baseline target with SME
    # disabled. Neither that spelling nor an MSR S0_* fallback confirms
    # the corresponding extension. Pin the two disassembly observations.
    def listing(cpu):
        flags = "+el3" if cpu else "-sme"
        return {w: " ".join(text.lower().split()) for _, w, text in
                decisions(Path(compiler), probes, [flags], cpu=cpu)}

    apple = listing("apple-m1")
    baseline = listing(None)
    assigned = enabled = aliases = 0
    generic = set()
    for (w, text), (canonical, printed) in zip(current, mc, strict=True):
        text = " ".join(text.lower().split())
        assert text == " ".join(printed.lower().split())
        # llvm-mc clears CRm on re-emission after warning. llvm-objdump
        # retained the original word, verified by listing23.
        if w & ~sbz in flag_forms:
            assert text == flag_forms[w & ~sbz] and canonical == w & ~sbz
        else:
            assert canonical == w
        # Varcha keeps the unallocated selectors structurally with the same
        # generic spelling and clears availability.
        if text.startswith("msr s0_"):
            generic.add(w)
        named = not apple[w].startswith("msr s0_")
        if named:
            assert text == apple[w]
        assigned += named
        alias = apple[w].startswith(("msr pm,", "smstart", "smstop"))
        if alias:
            assert apple[w] == baseline[w]
        aliases += alias
        active = named and not alias and not (w & ~sbz in flag_forms and w & sbz)
        enabled += active
        print(f"{w:08x} {int(active)} {text}")
    assert (assigned, aliases, enabled) == (168, 8, 115)
    assert len(generic) == 838
    assert set(words(msr)) - generic == {0xd503485f, 0xd500401f}
    assert len(set(words(msr)) & generic) == 10


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run reference checks with assertions enabled")
    main(*sys.argv[1:])
