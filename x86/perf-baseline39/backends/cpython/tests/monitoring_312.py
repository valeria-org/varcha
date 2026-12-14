"""Independent CPython 3.12.10 monitoring oracle. Never call a fixture."""
import dis
import opcode
import sys
import types

assert sys.implementation.name == "cpython" and sys.version_info[:3] == (3, 12, 10)
monitor = sys.monitoring
events = monitor.events
TOOL = 4
sources = [
    """
def compare(a, b, f):
    if a is None:
        return b
    if b is not None:
        return 2
    if a and not b:
        x = f(a)
    else:
        x = f(*b)
    x = f(x)
    x = f(x)
    return x + a
""",
    """
def sequence(xs, fn):
    try:
        for i in xs:
            if i is not None:
                yield fn(i+1)
            else:
                yield from fn(*xs)
    except Exception:
        return 2
    return 3
""",
    """
class B(A):
    def method(self):
        return super().method()
""",
    "def wide(a):\n    if a:\n" + "".join(
        f"        x{i} = {i}\n" for i in range(270)) + "        return x269\n    return a\n",
]


def functions(code):
    for child in code.co_consts:
        if isinstance(child, types.CodeType):
            if child.co_flags & 2:
                yield child
            yield from functions(child)


def cases():
    direct = (events.PY_START | events.PY_RESUME | events.PY_RETURN | events.PY_YIELD
              | events.CALL | events.JUMP | events.BRANCH | events.STOP_ITERATION)
    monitor.use_tool_id(TOOL, "static Varcha reference")
    try:
        for source in sources:
            root = compile(source, "source.py", "exec", optimize=0)
            for co in functions(root):
                for mask in (direct, *(1 << bit for bit in range(10)),
                             direct | events.LINE | events.INSTRUCTION):
                    monitor.set_local_events(TOOL, co, mask)
                    try:
                        yield co, mask
                    finally:
                        monitor.set_local_events(TOOL, co, events.NO_EVENTS)
    finally:
        monitor.free_tool_id(TOOL)


def main():
    monitored = {name: op for name, op in opcode.opmap.items() if name.startswith("INSTRUMENTED_")}
    assert set(monitored.values()) == set(range(237, 255))
    for op in range(256):
        name = dis._all_opname[op]
        if name.startswith("<"):
            print("slot", op, "-", "-", 0)
            continue
        if name in monitored:
            base = opcode.opmap.get(name.removeprefix("INSTRUMENTED_"))
        else:
            base = dis._deoptop(op)
        if base is None:
            print("slot", op, name, "-", 0)
            continue
        print("slot", op, name, base, opcode._inline_cache_entries[base])
        if name in monitored:
            for arg in (0, 1, 2, 3, 4, 7, 9, 15, 127, 255):
                for taken in (False, True):
                    value = arg if base >= opcode.HAVE_ARGUMENT else None
                    print("effect", op, arg, int(taken), dis.stack_effect(base, value, jump=taken))

    seen = set()
    for c, mask in cases():
        raw = c._co_code_adaptive
        code = c.co_code
        print("object", mask, raw.hex(), code.hex(), c.co_firstlineno,
              c.co_exceptiontable.hex() or "-", c.co_linetable.hex())
        pending = []
        for i in dis.get_instructions(c, adaptive=False, show_caches=False):
            physical = raw[i.offset]
            if physical in monitored.values():
                seen.add(physical)
                name = opcode.opname[physical].removeprefix("INSTRUMENTED_")
                if name not in ("LINE", "INSTRUCTION"):
                    assert i.opname == name
            assert raw[i.offset + 1] == code[i.offset + 1]
            if i.opcode == opcode.EXTENDED_ARG:
                pending.append(i.offset)
                continue
            start = pending[0] if pending else i.offset
            pending.clear()
            end = i.offset + 2 + 2 * opcode._inline_cache_entries[i.opcode]
            target = i.argval if i.opcode in opcode.hasjrel else "-"
            print("group", start, i.offset, end, i.opcode, target)
        assert not pending
    assert seen == set(monitored.values())


def bindings():
    """Optional second pass through the installed C ABI and Python API."""
    from varcha import (Decoder, PythonCode, python_deoptimize, python_monitoring_event,
                        python_opcode)
    objects = groups = words = 0
    seen = set()
    for code, mask in cases():
        objects += 1
        physical = PythonCode.from_code(code, monitored=True)
        reference = PythonCode.from_code(code)
        assert physical.code == code._co_code_adaptive
        assert physical.read() == reference.read()
        assert physical.deoptimize() == reference
        resolved = physical.resolve_monitoring()
        logical = Decoder(resolved.profile, resolved.code)
        baseline = Decoder(reference.profile, reference.code)
        for i, plain in zip(logical, baseline, strict=True):
            assert i.ip == plain.ip and i.opcode_offset == plain.opcode_offset
            assert i.replay() == resolved.code[i.ip:i.ip + i.len]
            assert python_deoptimize(i) == plain
            assert i.flow == plain.flow and i.effects == plain.effects
            assert i.format().split()[0] == opcode.opname[i.code]
            for n in range(i.ip, i.ip + i.opcode_offset + 2, 2):
                op = physical.code[n]
                if op in range(237, 255):
                    seen.add(op)
                    assert python_opcode(physical.profile, op).name == opcode.opname[op]
                    event = python_monitoring_event(physical.profile, op, physical.code[n + 1])
                    assert event & mask
            groups += 1
            words += i.len // 2
    assert seen == set(range(237, 255))
    assert (objects, groups, words) == (48, 7716, 8436)
    print(objects, "monitored snapshots,", groups, "groups,", words, "physical words")


if __name__ == "__main__":
    if sys.argv[1:] == ["--bindings"]:
        bindings()
    else:
        main()
