"""Check an installed Varcha wheel against AARCHMRS build 751 and LLVM 21.1.0 or 23.1.5.

Run from the source distribution with the Instructions.json path. The
independent reader checks the input revision and digest of all oracle rows.
"""
import argparse
from collections import Counter
from functools import cache
from pathlib import Path
import subprocess
import sys

import varcha as v


ORACLE = Path(__file__).resolve().parents[1] / "backends/arm/tests/movprfx/oracle.py"
REASONS = {
    v.ArmMovprfxViolation.FOLLOWER: "follower",
    v.ArmMovprfxViolation.DESTINATION: "destination",
    v.ArmMovprfxViolation.SOURCE_OVERLAP: "overlap",
    v.ArmMovprfxViolation.UNPREDICATED_REQUIRED: "plain",
    v.ArmMovprfxViolation.PREDICATE: "predicate",
    v.ArmMovprfxViolation.ELEMENT_SIZE: "size",
}


def profile():
    options = v.profile_options(v.Target.ARM)
    names = """sve2 sme2 f32mm f64mm sme-b16b16 sme-f16f16 sve-b16b16 sve-bfscale bf16
               faminmax fp8 fp8dot2 fp8dot4 fp8fma f8f16mm f8f32mm cpa fp16 i8mm
               aes pmull sha1 sha256 sha512 sha3 sm3 sm4 sme-f64f64 sme-i16i64 lut
               fcma rdm dotprod fhm"""
    bits = 0
    ext = 0
    for name in names.split():
        bits |= options[name]
    for mask in v.profile_extensions(v.Target.ARM).values():
        ext |= mask
    return v.Profile(v.Target.ARM, 64, bits, ext)


def assemble(word, consumer):
    if word & 0x00200000:
        kind = v.ArmMovprfxKind()
    else:
        bits = 8 << (word >> 22 & 3)
        policy = v.ArmSvePolicy.MERGE if word & 0x10000 else v.ArmSvePolicy.ZERO
        kind = v.ArmMovprfxKind(bits, policy, word >> 10 & 7)
    return v.arm_movprfx_prepend(kind, word >> 5 & 31, consumer)


def verify(head, tail, expected):
    info = v.arm_movprfx_query(head, tail)
    if info.verdict == v.ArmMovprfxVerdict.COMPATIBLE:
        assert expected == "ok" and info.violation == v.ArmMovprfxViolation.NONE
        assert info.operand is None
        raw = head.bytes + tail.bytes
        assert v.arm_movprfx_encode_pair(head, tail) == raw
        pair = assemble(int.from_bytes(head.bytes, "little"), tail)
        assert v.arm_movprfx_encode_pair(*pair) == raw
        return
    if expected == "unverified":
        assert info.verdict == v.ArmMovprfxVerdict.UNVERIFIED
        assert info.violation == v.ArmMovprfxViolation.NONE
        status = v.Status.UNSUPPORTED
    else:
        assert info.verdict == v.ArmMovprfxVerdict.REJECTED
        assert REASONS[info.violation] == expected
        status = v.Status.CONTEXT
    if expected == "overlap":
        assert info.operand is not None and 0 < info.operand < len(tail.operands)
    else:
        assert info.operand is None
    try:
        v.arm_movprfx_encode_pair(head, tail)
    except v.VarchaError as exc:
        assert exc.status == status
    else:
        raise AssertionError("emitted invalid or unverified pair")


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instructions", type=Path)
    parser.add_argument("--llvm23-bin", type=Path, help="directory with LLVM 23.1.5 llc and llvm-objdump")
    args = parser.parse_args()
    command = [sys.executable, "-B", ORACLE, args.instructions]
    if args.llvm23_bin:
        command.extend(["--llvm23-bin", args.llvm23_bin])
    rows = subprocess.check_output(command, text=True)
    full = profile()

    @cache
    def read(word, ip):
        return v.decode(full, int(word, 16).to_bytes(4, "little"), ip)

    totals = Counter()
    disputed = set()
    for row in rows.splitlines():
        key, tail, head, _diagnostic, expected = row.split()
        if expected == "unverified":
            disputed.add(key)
        try:
            verify(read(head, 0), read(tail, 4), expected)
        except Exception as exc:
            raise AssertionError(row) from exc
        totals[expected] += 1
    assert not disputed, disputed
    if args.llvm23_bin:
        assert totals == {"ok": 6498, "follower": 117990, "destination": 4654, "overlap": 16346,
                          "plain": 21972, "predicate": 6344, "size": 9336}
    else:
        assert totals == {"ok": 6412, "follower": 115764, "destination": 4552, "overlap": 15930,
                          "plain": 21228, "predicate": 6312, "size": 9288}
    print(sum(totals.values()), "MOVPRFX pairs in installed bindings", totals)


if __name__ == "__main__":
    main()
