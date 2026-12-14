"""Compare private F0 arities to five pinned Mono JIT source snapshots.

Run against an installed Varcha package. Only reads local C source. The
backend guide links the exact revisions. Source files are never built.
"""
import argparse
import hashlib
from pathlib import Path
import re

from varcha import Flow, Profile, Target, cil_mono_operator, decode


SNAPSHOTS = (
    ("mono-2018-06", "mono-june2018", "bc665a1dcd67ed7332ad9e2de6ca7adf90fb3676", 31),
    ("mono-2018-09", "mono-sep2018", "0b8734b4755dc23ad142f08496d6aec5563a3c63", 30),
    ("mono612", "mono-6.12.0.182", "8fa2b3feec71d60d3f85f6f19a4c0ff718b5aa96", 31),
    ("mono900", "v9.0.0", "d9432fd5510de5510d5728f12dea69f8f6e200b7", 34),
    ("mono-runtime-b9bafb9d", "runtime-b9bafb9d", "5e3a689098fe44c20276b6ea90369bebc24ab387", 35),
)


def handlers(path: Path, expected: str) -> dict[str, str]:
    data = path.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if digest != expected:
        raise ValueError(f"{path} differs from pinned source ({digest})")
    # Narrow to the outer instruction switch in these exact files. Nested
    # switches in individual handlers use deeper indentation.
    cases = {}
    for arm in re.split(r"^\t\t(?:case |default:)", data.decode(), flags=re.M):
        label = re.match(r"MONO_CEE_(MONO_\w+):", arm)
        if label:
            name = label[1].lower()
            assert name not in cases, name
            cases[name] = arm[label.end():]
    return cases


def arity(cases: dict[str, str], name: str) -> tuple[int, int] | None:
    # This is a source-specific check of explicit stack actions. Follow the
    # shared pointer-load path and the two no-op LMF labels.
    body = cases[name]
    if "goto mono_ldptr;" in body:
        body = cases["mono_ldptr_profiler_allocation_count"].split("mono_ldptr:", 1)[1]
    if name == "mono_save_lmf":
        assert not body.strip()
        body = cases["mono_restore_lmf"]
    if name in {"mono_icall", "mono_calli_extra_arg"}:
        assert "param_count" in body and "sp -=" in body and "*sp++" in body
        return None
    if name == "mono_dyn_call":
        assert "OP_DYN_CALL" in body and "sp -= 2;" in body
        assert "sp [0]->dreg" in body and "sp [1]->dreg" in body
    # Rethrow consumes the exception then ends the block. The subsequent
    # stack reset is not an extra explicit operand.
    if name == "mono_rethrow":
        assert "sp = stack_start;" in body and "OP_RETHROW" in body
        body = body.split("sp = stack_start;", 1)[0]
    pops = body.count("--sp;") + sum(map(int, re.findall(r"sp -= (\d+);", body)))
    pushes = len(re.findall(r"\*sp\s*\+\+\s*=", body))
    assert body.count("sp -=") == len(re.findall(r"sp -= (\d+);", body))
    assert not re.search(r"\bsp\s*(?:\+=|=|--)|\+\+sp\b", body), name
    return pops, pushes


def check(root: Path, profile_name: str, file: str, digest: str, expected: int) -> int:
    p = Profile.named(Target.CIL, profile_name)
    cases = handlers(root / f"{file}-method-to-ir.c", digest)
    ops = {op.name: (n, op) for n in range(256) if (op := cil_mono_operator(n, p))}
    assert len(ops) == expected
    assert set(ops) - set(cases) == {"mono_cisinst", "mono_ccastclass"}
    assert not set(cases) - set(ops)
    differences = []
    fixed = 0
    for name in sorted(cases):
        sub, op = ops[name]
        result = arity(cases, name)
        fixed += result is not None
        counts = result if result is not None else (None, None)
        assert (op.pop, op.push) == counts, (profile_name, name, counts, op)
        i = decode(p, bytes([0xf0, sub]) + bytes(op.width))
        assert (i.effects.pop, i.effects.push) == counts, (profile_name, name)
        assert i.cil_effects() == i.effects
        if (op.declared_pop, op.declared_push) != counts:
            differences.append(name)
            assert (sub, op.declared_pop, op.declared_push, op.declared_flow) == (15, 0, 1, Flow.NEXT)
            assert (op.pop, op.push, op.flow) == (2, 0, Flow.CALL)
    assert differences == ["mono_dyn_call"]
    print(f"{profile_name}: {fixed} fixed handlers, 2 variable calls, 2 absent handlers")
    return fixed


def main() -> None:
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", type=Path)
    args = parser.parse_args()
    total = sum(check(args.sources, *s) for s in SNAPSHOTS)
    assert total == 141
    print(f"{total} fixed arities checked. Only DYN_CALL differs from the declared counts.")


if __name__ == "__main__":
    main()
