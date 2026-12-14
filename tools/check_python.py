"""Compare the installed Varcha package with CPython's own bytecode and tables.

Run with CPython 3.11.9 or 3.12.10. Only inspect the replacement bytes.
"""
import dis
from importlib.util import find_spec
import sys
from types import CodeType

from varcha import Decoder, Operand, PythonCode


MODULES = (
    "dis", "collections", "json", "statistics", "functools", "operator",
    "fractions", "contextlib", "dataclasses", "enum", "io", "typing",
)


def walk(code):
    yield code
    for value in code.co_consts:
        if isinstance(value, CodeType):
            yield from walk(value)


def compare(code):
    source = PythonCode.from_code(code)
    tables = source.read()
    # dis hides inline caches by default but reports EXTENDED_ARG separately.
    expected = [i for i in dis.get_instructions(code) if i.opname != "EXTENDED_ARG"]
    assert tables.instructions == len(expected), "grouped instruction count"
    offset = jumps = 0
    decoded = Decoder(source.profile, source.code)
    for item, ref in zip(decoded, expected, strict=True):
        assert item.ip == offset and item.ip + item.opcode_offset == ref.offset, ref
        assert (item.code, item.mnemonic) == (ref.opcode, ref.opname), ref
        assert item.encode() == code.co_code[offset:offset + item.len], ref
        if ref.opcode in dis.hasjrel:
            assert item.operands[0] == Operand.target(ref.argval), ref
            jumps += 1
        offset += item.len
    assert offset == len(code.co_code), "byte coverage"

    handlers = [(h.start, h.end, h.target, h.depth, h.lasti) for h in tables.handlers]
    assert handlers == list(dis.Bytecode(code).exception_entries), "exception handlers"
    positions = [(p.line, p.end_line, p.column, p.end_column)
                 for p in tables.positions for _ in range(p.start, p.end, 2)]
    assert positions == list(code.co_positions()), "physical word positions"
    identity = {p: p for p in range(0, len(source.code) + 1, 2)}
    assert source.remap(source.code, identity).read() == tables, "identity remapping"
    return tables, jumps


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    if sys.implementation.name != "cpython" or sys.version_info[:3] not in ((3, 11, 9), (3, 12, 10)):
        raise SystemExit("Expected CPython 3.11.9 or 3.12.10")
    objects = instructions = positions = handlers = jumps = 0
    for name in MODULES:
        spec = find_spec(name)
        if spec is None or not hasattr(spec.loader, "get_code"):
            raise SystemExit(f"No standard-library code loader for {name}")
        root = spec.loader.get_code(name)
        if not isinstance(root, CodeType):
            raise SystemExit(f"No code object for {name}")
        for code in walk(root):
            try:
                tables, branches = compare(code)
            except Exception as exc:
                raise AssertionError(f"{name}.{code.co_qualname} at line {code.co_firstlineno}") from exc
            objects += 1
            instructions += tables.instructions
            positions += len(tables.positions)
            handlers += len(tables.handlers)
            jumps += branches
    print(f"CPython {sys.version.split()[0]} over {len(MODULES)} modules, {objects} code objects, "
          f"{instructions} instructions, {jumps} jumps, {positions} position runs, {handlers} handlers")


if __name__ == "__main__":
    main()
