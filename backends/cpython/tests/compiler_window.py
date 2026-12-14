"""Static comparison with CPython 3.12.10 Python/opcode_metadata.h.

Pass the path to the pinned header. Uses the installed wheel and CPython
3.12.10. Neither C source nor the instruction samples are executed.
"""
import argparse
import ast
import dis
import hashlib
import opcode
import operator
from pathlib import Path
import re
import sys

from varcha import Profile, Target, python_compiler_window

SHA256 = "3137b92191582d9855c5bc71ebcf3cd2d12a5da01ca690708932fdaa22d6014c"
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
       ast.BitAnd: operator.and_, ast.RShift: operator.rshift}
GRID = (0, 1, 2, 3, 4, 7, 9, 15, 127, 255, 256, 65534, 65535, 65536, 0x3fffffff)


def arithmetic(node, arg):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.Name):
        return {"oparg": arg, "FVS_MASK": 4, "FVS_HAVE_SPEC": 4}[node.id]
    if isinstance(node, ast.BinOp):
        return OPS[type(node.op)](arithmetic(node.left, arg), arithmetic(node.right, arg))
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
        return int(arithmetic(node.left, arg) == arithmetic(node.comparators[0], arg))
    raise ValueError(ast.dump(node))


def count(expression, arg):
    def truth(match):
        return str(int(bool(arithmetic(ast.parse(match[1], mode="eval").body, arg))))
    expression = re.sub(r"\((\(\(?oparg (?:&|==) \w+(?:\) == FVS_HAVE_SPEC)?\)) \? 1 : 0\)",
                        truth, expression)
    return arithmetic(ast.parse(expression, mode="eval").body, arg)


def extract(text, side):
    fragment = text.split(f"_PyOpcode_num_{side}(int opcode, int oparg, bool jump) {{")[1]
    cases = re.findall(r"case (\w+):\s*return ([^;]+);", fragment.split("default:")[0])
    assert len(cases) == len(dict(cases)) == 192
    return dict(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("header", type=Path)
    path = parser.parse_args().header
    if not __debug__ or sys.implementation.name != "cpython" or sys.version_info[:3] != (3, 12, 10):
        raise SystemExit("use CPython 3.12.10 with assertions enabled")
    data = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("expected Python/opcode_metadata.h from CPython v3.12.10")
    tables = [extract(data.decode(), side) for side in ("popped", "pushed")]
    profile = Profile(Target.CPYTHON, 312)
    adaptive = Profile(Target.CPYTHON, 312, 1)
    monitored = Profile(Target.CPYTHON, 312, 3)
    baseline = specialized = events = 0
    for op in range(opcode.MIN_INSTRUMENTED_OPCODE):
        family = dis._deoptop(op)
        name = dis.opname[family]
        if name.startswith("<"):
            continue
        for arg in GRID:
            wanted = tuple(count(table[name], arg) for table in tables)
            result = python_compiler_window(adaptive if op != family else profile, op, arg)
            assert result == wanted, (op, name, arg, result, wanted)
            if op == family:
                baseline += 1
            else:
                specialized += 1
    for op in range(opcode.MIN_INSTRUMENTED_OPCODE, 253):
        name = dis.opname[op].removeprefix("INSTRUMENTED_")
        for arg in GRID:
            wanted = tuple(count(table[name], arg) for table in tables)
            assert python_compiler_window(monitored, op, arg) == wanted
            events += 1
    assert (baseline, specialized, events) == (111 * len(GRID), 64 * len(GRID), 16 * len(GRID))
    print(f"CPython 3.12.10 matched {baseline} baseline, {specialized} specialized "
          f"and {events} instrumented compiler windows")


if __name__ == "__main__":
    main()
