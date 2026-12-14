"""Optional installed-wheel comparison with CPython's own installed standard library.

Use the Windows CPython 3.11.9 or 3.12.10 distribution. Read installed source
or use the standard zip loader for the embeddable distribution. No inspected
module is imported or executed by this check.
"""
from collections import Counter
import dis
from pathlib import Path, PurePosixPath
import sys
from types import CodeType
import warnings
import zipfile
import zipimport

from varcha import (Operand, Profile, PythonCode, Status, Target, VarchaError,
                    decode, python_canonical, python_select)


def walk(code):
    yield code
    for value in code.co_consts:
        if isinstance(value, CodeType):
            yield from walk(value)


def modules():
    folder = Path(sys.base_prefix)
    archive = folder / f"python{sys.version_info.major}{sys.version_info.minor}.zip"
    if archive.is_file():
        with zipfile.ZipFile(archive) as z:
            for name in sorted(z.namelist()):
                path = PurePosixPath(name)
                if path.suffix != ".pyc" or path.stem == "__init__":
                    continue
                importer = zipimport.zipimporter(str(archive.joinpath(*path.parent.parts)))
                yield name, importer.get_code(path.stem)
        return
    lib = folder / "Lib"
    if not lib.is_dir():
        raise SystemExit("Expected a Windows CPython installation or embeddable zip")
    for path in sorted(lib.rglob("*.py")):
        relative = path.relative_to(lib)
        if path.stem == "__init__" or "test" in relative.parts or "tests" in relative.parts:
            continue
        if relative.parts[0] in {"site-packages", "idlelib", "ensurepip", "lib2to3", "turtledemo"}:
            continue
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            yield str(relative), compile(path.read_bytes(), str(relative), "exec", dont_inherit=True)


def groups(code):
    """Pair each dis result with its earliest prefix. Hidden caches stay in the group."""
    first = None
    for op in dis.get_instructions(code):
        if first is None:
            first = op.offset
        if op.opname != "EXTENDED_ARG":
            yield first, op
            first = None
    assert first is None


def check_splice(code, src, old, positions, handlers, totals):
    # Put 256 artificial words across the first non-self branch. Check labels
    # by corresponding logical instruction, independent of the width choices.
    jump = next(((p, op.argval) for p, op in old
                 if op.opcode in dis.hasjrel and op.argval != p), None)
    if jump is None:
        return
    cut = max(jump)
    padding = bytes([dis.opmap["NOP"], 0]) * 256
    edited = src.splice(cut, cut, padding)
    copy = code.replace(co_code=edited.code, co_exceptiontable=edited.exceptions,
                        co_linetable=edited.locations)
    assert copy.co_code == edited.code
    new = list(groups(copy))
    k = next(i for i, (p, _) in enumerate(old) if p == cut)
    assert len(new) == len(old) + 256
    start = new[k][0]
    assert edited.code[start:start + len(padding)] == padding
    del new[k:k+256]
    mapping = {p: q for (p, _), (q, _) in zip(old, new)}
    mapping[len(src.code)] = len(edited.code)
    assert mapping[cut] == start + len(padding)
    expected = []
    for i, ((p, old_op), (q, new_op)) in enumerate(zip(old, new)):
        if i == k:
            expected += [(None,) * 4] * 256
        assert old_op.opcode == new_op.opcode
        if old_op.opcode in dis.hasjrel:
            assert new_op.argval == mapping[old_op.argval]
            totals["relocated_edges"] += 1
        else:
            assert old_op.arg == new_op.arg
        extra = ((new_op.offset - q) - (old_op.offset - p)) // 2
        assert extra >= 0
        totals["added_prefixes"] += extra
        end = old[i+1][0] if i+1 < len(old) else len(src.code)
        expected += [positions[p // 2]] * extra + positions[p // 2:end // 2]
    assert list(copy.co_positions()) == expected
    expected_handlers = [(mapping[a], start if b == cut else mapping[b], mapping[t], d, l)
                         for a, b, t, d, l in handlers]
    assert list(dis.Bytecode(copy).exception_entries) == expected_handlers
    totals["relocated_handlers"] += len(handlers)
    totals["spliced_objects"] += 1


def check(code, totals):
    src = PythonCode.from_code(code)
    meta = src.read()
    positions = [(p.line, p.end_line, p.column, p.end_column) for p in meta.positions
                 for _ in range(p.start, p.end, 2)]
    assert positions == list(code.co_positions())
    handlers = [(h.start, h.end, h.target, h.depth, h.lasti) for h in meta.handlers]
    assert handlers == list(dis.Bytecode(code).exception_entries)
    n = 0
    targets = set()
    old = list(groups(code))
    for start, i in old:
        totals["prefixes"] += (i.offset - start) // 2
        n += 1
        if i.opname in ("FOR_ITER", "SEND"):
            totals[i.opname] += 1
            if sys.version_info.minor == 12:
                want = "END_FOR" if i.opname == "FOR_ITER" else "END_SEND"
                assert src.code[i.argval] == dis.opmap[want]
                targets.add(i.argval)
    assert meta.instructions == n
    check_splice(code, src, old, positions, handlers, totals)
    if targets:
        # Keep one bytecode stream and one position/handler layout. Change a
        # single cleanup opcode without moving any word or entering the VM.
        at = min(targets)
        changed = src.code[:at] + bytes([dis.opmap["NOP"]]) + src.code[at+1:]
        try:
            PythonCode(src.profile, changed, src.exceptions, src.locations, src.first_line).read()
        except VarchaError as error:
            assert error.status == Status.INVALID
        else:
            raise AssertionError("accepted wrong cleanup target")
        totals["negative_controls"] += 1
    totals["objects"] += 1
    totals["instructions"] += meta.instructions
    totals["position_runs"] += len(meta.positions)
    totals["handlers"] += len(meta.handlers)


def check_operands(code, totals, seen):
    """Rebuild one example of every distinct logical wire image via dis."""
    data = code.co_code
    version = sys.version_info.minor
    profile = Profile(Target.CPYTHON, 300 + version)
    for start, row in groups(code):
        totals["instructions"] += 1
        if row.opname in ("FOR_ITER", "SEND"):
            totals[row.opname] += 1
        end = row.offset + 2 * (1 + dis._inline_cache_entries[row.opcode])
        raw = data[start:end]
        if raw in seen:
            continue
        seen.add(raw)
        arg = row.arg
        if arg is None:
            args = ()
        elif row.opcode in dis.hasjrel:
            args = (Operand.target(row.argval),)
            totals["targets"] += 1
        elif row.opcode in dis.hasname:
            bits = int(row.opname == "LOAD_GLOBAL")
            if version == 12:
                bits += {"LOAD_ATTR": 1, "LOAD_SUPER_ATTR": 2}.get(row.opname, 0)
            args = (Operand.index(arg >> bits),
                    *(Operand.imm((arg >> i) & 1) for i in range(bits)))
        elif row.opcode in dis.haslocal + dis.hasfree + dis.hasconst:
            args = (Operand.index(arg),)
        elif row.opcode in dis.hascompare and version == 12:
            args = (Operand.imm(arg >> 4), Operand.imm(arg & 15))
        else:
            args = (Operand.imm(arg),)
        actual = decode(profile, raw, start)
        assert actual.operands == args and actual.replay() == raw and actual.encode() == raw, row
        rebuilt = python_select(profile, row.opname, *args)
        normalized = python_canonical(actual)
        fresh = rebuilt.encode(start)
        assert fresh == normalized.encode() and rebuilt.effects == actual.effects, row
        if fresh != raw:
            # The compiler can retain redundant prefixes or an unused argument
            # byte. A shorter instruction still has to preserve the same target.
            assert len(fresh) < len(raw) or arg is None
            assert decode(profile, fresh, start).operands == args
            totals["nonminimal"] += 1
        totals["prefixed"] += start != row.offset
        totals["distinct"] += 1
    totals["objects"] += 1


def main():
    if not __debug__ or sys.implementation.name != "cpython" or sys.version_info[:3] not in (
        (3, 11, 9), (3, 12, 10)
    ):
        raise SystemExit("Run under CPython 3.11.9 or 3.12.10 with assertions enabled")
    if sys.argv[1:] not in ([], ["--operands"]):
        raise SystemExit("usage: stdlib.py [--operands]")
    seen = set()
    totals = Counter()
    for name, top in modules():
        totals["modules"] += 1
        for code in walk(top):
            try:
                if sys.argv[1:]:
                    check_operands(code, totals, seen)
                else:
                    check(code, totals)
            except Exception as exc:
                raise AssertionError(f"{name}.{code.co_qualname} line {code.co_firstlineno}") from exc
    assert totals["modules"] and totals["instructions"] and totals["FOR_ITER"] and totals["SEND"]
    print(sys.version.split()[0], dict(totals))


if __name__ == "__main__":
    main()
