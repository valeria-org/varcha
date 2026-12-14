"""Check A64 scalar FP assembly, availability and metadata in an installed wheel.

Pass the AARCHMRS 2026-03_rel build 751 Instructions.json file. LLVM MC
21.1.0 supplies the disassembly and reassembly witnesses.
"""
import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import varcha as v

# Isolated wheel tests omit the script directory from the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import check_aarchmrs as arm
finally:
    sys.path.pop(0)


DIGEST = "39ef5c8b5864a7b3b2e33a1ba1a379a2d4d4bda534b20fc02525c6f999abb384"


def witnesses(path):
    raw = path.read_bytes()
    assert hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == arm.DIGEST
    tree, = [t for t in json.loads(raw)["instructions"] if t["name"] == "A64"]
    rows = list(arm.inventory(tree))
    samples = [[w for w in arm.probes("A64", node) if w[3] in (0x1e, 0x1f, 0x9e)]
               for _, node in rows]
    candidates = dict.fromkeys(w for group in samples for w in group)
    verified = arm.oracle("A64", candidates)
    selected = arm.corroborated("A64", rows, samples, verified)
    data = "".join(f"{key} {raw.hex()} {'|'.join(sorted(names))}\n"
                   for raw, (key, names) in sorted(selected.items()))
    assert hashlib.sha256(data.encode()).hexdigest() == DIGEST
    assert len(selected) == 3090 and len({key for key, _ in selected.values()}) == 266
    invalid = {w: node["name"] for (_, node), group in zip(rows, samples, strict=True)
               for w in group if w not in selected}
    assert len(invalid) == 96 and len(set(invalid.values())) == 12
    # In the W-register fixed-point forms the high bit of scale must be one.
    assert all(w not in verified and key.endswith("_float2fix") and not w[1] & 128
               for w, key in invalid.items())
    return selected, invalid


def rejects(status, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except v.VarchaError as err:
        assert err.status == status
    else:
        raise AssertionError(f"expected {status.name}")


def verify(raw, names, profiles, counts):
    full, base, disabled = profiles
    i = v.decode(full, raw)
    assert i.available and i.replay() == raw and i.encode() == raw
    assert any(i.mnemonic.lower() == text.split()[0].lower() for text in names)
    conditional = i.mnemonic in ("fccmp", "fccmpe", "fcsel")
    cc = (raw[1] >> 4) if conditional else None
    rebuilt = v.arm_fp_assemble(full, i.mnemonic, *i.operands, condition=cc)
    assert rebuilt.encode() == raw and (rebuilt.code, rebuilt.modifiers) == (i.code, i.modifiers)
    selected = v.arm_select(i.mnemonic, *i.operands, profile=full, condition=cc)
    assert selected.encode() == raw and not selected.bytes
    assert (selected.code, selected.operands, selected.modifiers, selected.effects) == (
        i.code, i.operands, i.modifiers, i.effects)
    info = i.arm_fp_info()
    assert info.condition == cc and rebuilt.arm_fp_info() == info
    if i.mnemonic == "fcsel":
        # AL and NV always select Vn, independently of the current NZCV.
        reads = 2 if cc >= 14 else 6
        assert i.effects.reads == rebuilt.effects.reads == info.effects.reads == reads
    status = i.arm_fp_status()
    assert status.available and rebuilt.arm_fp_status() == status
    copy = i.mnemonic in ("fcsel", "fmov")
    assert (status.fpcr_read == v.ArmFpcrRead.NONE) == copy
    if copy:
        assert not status.fpsr_may_set and status.merge_operand is None
    if status.merge_operand is not None:
        assert status.merge_operand < len(i.operands)
    assert bool(status.fpsr_may_set & v.ArmFpsr.DZC) == (i.mnemonic == "fdiv")
    if conditional:
        for nzcv in range(16):
            expected = v.arm_condition_holds(cc, nzcv)
            resolved = i.arm_fp_info(nzcv)
            assert resolved == rebuilt.arm_fp_info(nzcv) and resolved.condition_passed == expected
            state = i.arm_fp_status(nzcv)
            assert state == rebuilt.arm_fp_status(nzcv)
            compared = i.mnemonic != "fcsel" and expected
            assert state.fpcr_read == (v.ArmFpcrRead.ALWAYS if compared else v.ArmFpcrRead.NONE)
            assert state.fpsr_may_set == (status.fpsr_may_set if compared else 0)
            if i.mnemonic == "fcsel":
                assert resolved.effects.reads == (2 if expected else 4)
            elif not expected:
                flags = raw[0] & 15
                e = resolved.effects
                assert (e.reads, e.written, e.set, e.cleared) == (0, 0, flags, flags ^ 15)
            counts["resolved"] += 1
    for p in (base, disabled):
        other = v.decode(p, raw)
        assert other.replay() == raw and other.arm_fp_info() == info
        assert other.arm_fp_status() == replace(status, available=other.available)
        if other.available:
            assert p == base and other.encode() == raw
            assert v.arm_select(i.mnemonic, *i.operands, profile=p, condition=cc).encode() == raw
            counts["enabled on base"] += 1
        else:
            rejects(v.Status.PROFILE, other.encode)
            rejects(v.Status.PROFILE, v.arm_select, i.mnemonic, *i.operands, profile=p, condition=cc)
            rejects(v.Status.PROFILE, v.arm_fp_assemble, p, i.mnemonic, *i.operands, condition=cc)
            counts["inactive on base" if p == base else "inactive on NO_FP"] += 1


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instructions", type=Path)
    args = parser.parse_args()
    assert "LLVM version 21.1.0" in subprocess.check_output(["llvm-mc", "--version"], text=True)
    words, invalid = witnesses(args.instructions)
    base = v.Profile.named(v.Target.ARM, "a64")
    disabled = replace(base, options=v.profile_options(v.Target.ARM)["no-fp"])
    profiles = arm.profile("A64"), base, disabled
    counts = Counter()
    for raw, (key, names) in words.items():
        try:
            verify(raw, names, profiles, counts)
        except Exception as exc:
            raise AssertionError(f"{key} {raw.hex()} {sorted(names)}") from exc
    for raw in invalid:
        rejects(v.Status.INVALID, v.decode, profiles[0], raw)
    assert counts == {"enabled on base": 1612, "inactive on base": 1478,
                      "inactive on NO_FP": 3090, "resolved": 1728}
    print(len(words), "scalar FP words", len(invalid), "invalid scales", counts)


if __name__ == "__main__":
    main()
