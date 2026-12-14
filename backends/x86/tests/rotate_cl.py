"""Independent CL-rotate check and shared symbolic libLISA evaluator.

Use the 128-bit stack operations in the pinned model. Compare all inputs
symbolically, without importing an external solver or executing samples.
See ../FLAGS.md for the model version and matching limits.
"""
from functools import cache


# Reduced ordered binary decision diagrams. 0 and 1 are terminals.
# Each other node tests one input bit, with strictly larger variables below.
nodes = [(256, 0, 0), (256, 1, 1)]


@cache
def node(bit, lo, hi):
    if lo == hi:
        return lo
    if len(nodes) > 16000:
        raise ValueError("too many nodes")
    nodes.append((bit, lo, hi))
    return len(nodes) - 1


def var(bit):
    return node(99 - bit, 0, 1)


@cache
def choose(test, yes, no):
    if test < 2:
        return yes if test else no
    if yes == no:
        return yes
    if yes == 1 and no == 0:
        return test
    a, b, c = nodes[test], nodes[yes], nodes[no]
    bit = min(a[0], b[0], c[0])

    def branch(i):
        return choose(a[i] if a[0] == bit else test,
                      b[i] if b[0] == bit else yes,
                      c[i] if c[0] == bit else no)

    return node(bit, branch(1), branch(2))


def inv(x):
    return choose(x, 0, 1)


def xor(x, y):
    return choose(x, inv(y), y)


def reset():
    choose.cache_clear()
    node.cache_clear()
    del nodes[2:]


def literal(n, size=128):
    return [(n >> i) & 1 for i in range(size)]


def less(a, b):
    # Resolve the most significant unequal bit first. Prefix equality
    # keeps comparisons against a shifted copy compact.
    equal, result = 1, 0
    for x, y in zip(reversed(a), reversed(b)):
        differs = xor(x, y)
        result = choose(choose(equal, differs, 0), y, result)
        equal = choose(differs, 0, equal)
        if not equal:
            break
    return result


def zero(a):
    result = 1
    for bit in a:
        result = choose(bit, 0, result)
    return result


def shifted(op, a, b):
    # The 128-bit stack uses seven shift bits. Rotate casts to u32 first.
    for i, cond in enumerate(b[:32 if op == "Rol" else 7]):
        if not cond:
            continue
        n = (1 << i) % len(a)
        if op == "Rol":
            result = a[-n:] + a[:-n]
        elif op == "Shl":
            result = [0] * n + a[:len(a) - n]
        else:
            result = a[n:] + [a[-1]] * n
        a = result if cond == 1 else [choose(cond, x, y) for x, y in zip(result, a)]
    return a


def extract(a, b):
    assert all(bit < 2 for bit in b)
    selected = [x for x, bit in zip(a, b) if bit]
    return selected + [0] * (128 - len(selected))


def bitmask(a):
    high = choose(a[-1], 0, inv(zero(a[7:])))
    return [choose(high, 1, less(literal(i, 7), a[:7])) for i in range(128)]


def evaluate(expr, sources, memory_index=None):
    args = []
    for arg in expr["arg_interpretation"]:
        if "Const" in arg:
            args.append(literal(expr["consts"][arg["Const"]]))
            continue
        spec = arg["Input"]
        x = sources[spec["index"]]
        assert spec["num_bits"] == len(x)
        fmt = spec["encoding"]
        assert fmt in ("SignedLittleEndian", "UnsignedLittleEndian", "SignedBigEndian", "UnsignedBigEndian")
        if fmt.endswith("LittleEndian") != (spec["index"] == memory_index):
            # In libLISA a register is numeric and a byte slice starts at
            # the low address. Reverse bytes for the opposite encoding.
            # A double shift can use any contiguous byte prefix.
            assert len(x) % 8 == 0
            x = [x[j + k] for j in range(len(x) - 8, -1, -8) for k in range(8)]
        pad = x[-1] if fmt.startswith("Signed") else 0
        args.append(x + [pad] * (128 - len(x)))
    stack = []
    for op in expr["expr"]["ops"]:
        if isinstance(op, dict):
            if "Const" in op:
                stack.append(literal(op["Const"]))
            elif "Hole" in op:
                stack.append(args[op["Hole"]])
            elif "SignExtend" in op:
                size = op["SignExtend"]["num_bits"]
                value = stack.pop()[:size]
                stack.append(value + [value[-1]] * (128 - size))
            elif "Rol" in op:
                size = op["Rol"]["num_bits"]
                b = stack.pop()
                stack.append(shifted("Rol", stack.pop()[:size], b) + [0] * (128 - size))
            else:
                assert "Crop" in op or "Select" in op
                start = 0 if "Crop" in op else op["Select"]["num_skip"]
                size = op["Crop"]["num_bits"] if "Crop" in op else op["Select"]["num_take"]
                stack.append(stack.pop()[start:start + size] + [0] * (128 - size))
        elif op == "Not":
            stack.append([inv(x) for x in stack.pop()])
        elif op == "BitMask":
            stack.append(bitmask(stack.pop()))
        elif op == "Parity":
            even = 1
            for b in stack.pop()[:8]:
                even = xor(even, b)
            stack.append([even] + [0] * 127)
        elif op == "IsZero":
            stack.append([zero(stack.pop())] + [0] * 127)
        elif op == "TrailingZeros":
            # libLISA models the full i128. Its all-zero case returns 128.
            bits = stack.pop()
            count = literal(128, 8)
            for position in range(127, -1, -1):
                if bits[position]:
                    count = [choose(bits[position], v, old)
                             for v, old in zip(literal(position, 8), count)]
            stack.append(count + [0] * 120)
        else:
            b, a = stack.pop(), stack.pop()
            if op == "CmpLt":
                bit = choose(xor(a[-1], b[-1]), a[-1], less(a, b))
                stack.append([bit] + [0] * 127)
            elif op == "ExtractBits":
                stack.append(extract(a, b))
            elif op in ("Add", "Sub"):
                if op == "Sub":
                    b = [inv(v) for v in b]
                z, carry = [], 1 if op == "Sub" else 0
                for x, y in zip(a, b):
                    z.append(xor(xor(x, y), carry))
                    carry = choose(xor(x, y), carry, x)
                stack.append(z)
            elif op in ("Shl", "Shr"):
                stack.append(shifted(op, a, b))
            elif op == "Xor":
                stack.append([xor(x, y) for x, y in zip(a, b)])
            elif op == "Or":
                stack.append([choose(x, 1, y) for x, y in zip(a, b)])
            elif op == "And":
                stack.append([choose(x, y, 0) for x, y in zip(a, b)])
            else:
                raise ValueError(op)
    result, = stack
    return result[0]


def terms(row, width, n, memory=False, *, shift=False, flag=5):
    """Prove the full flag function reduces to at most two XOR inputs."""
    reset()
    flow = row["dataflows"]
    assert not flow["found_dependent_bytes"] and len(flow["addresses"]["memory"]) == 1 + memory
    if memory:
        assert flow["addresses"]["memory"][1]["size"] == {"start": width // 8, "end": width // 8}
    (idx, output), = [(i, o) for i, o in enumerate(flow["outputs"])
                      if o["target"].get("Reg") == [{"GpReg": "RFlags"}, {"start_byte": flag, "end_byte": flag}]]
    expr = output["computation"]
    if expr is None:
        return None
    assert expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"
    regs = [var(i) for i in range(width)]
    used = 6 if width == 64 else 5
    sources = []
    memory_index = None
    for j, src in enumerate(output["inputs"]["inputs"]):
        if "Mem" in src["Dest"]:
            assert memory and memory_index is None
            assert src["Dest"]["Mem"] == [1, {"start_byte": 0, "end_byte": width // 8 - 1}]
            memory_index = j
            sources.append(regs)
            continue
        reg, span = src["Dest"]["Reg"]
        key = reg["GpReg"]
        start, end = span["start_byte"], span["end_byte"]
        if shift:
            # Only the data operand can follow ModRM.r/m. The count and
            # prior flags must remain fixed even when RCX is selectable.
            location = {"InputForOutput": {"output_index": idx, "input_index": j}}
            mapped = any(location in p["mapping"]["Register"]["locations"] for p in row["parts"])
            assert mapped == (key == "Rax")
        if key == "RFlags":
            assert start == end and start in (0, 5)
            sources.append([var(64 if start == 0 else 65)])
        elif key == "Rax":
            assert not memory
            high = width == 8 and flow["addresses"]["instr"].startswith("D2") and int(
                flow["addresses"]["instr"][-1], 16) & 4
            assert start == int(bool(high)) and end - start + 1 == width // 8
            mapping = row["parts"][0]["mapping"]["Register"]
            assert {"InputForOutput": {"output_index": idx, "input_index": j}} in mapping["locations"]
            sources.append(regs)
        elif key == "Rcx":
            assert start == 0
            if end == 0:
                # The upper bits of CL stay symbolic, even though the
                # result should depend only on the masked count.
                sources.append(literal(n, used) + [var(66 + i) for i in range(used, 8)])
            else:
                assert not row["parts"] and width == (end + 1) * 8
                sources.append(literal(n, used) + regs[used:])
        else:
            raise ValueError(key)
    if not shift:
        assert (memory_index is not None) == memory
    value = evaluate(expr, sources, memory_index)
    # Derive support and constant from the zero-input path. Reconstruct
    # the entire canonical diagram to catch all nonlinear dependencies.
    support, ident = [], value
    while ident >= 2:
        bit, ident, _ = nodes[ident]
        support.append(99 - bit)
    rebuilt = ident
    assert len(support) <= 2
    for bit in support:
        assert bit < width or bit == 64
        rebuilt = xor(rebuilt, var(bit))
    assert rebuilt == value
    if memory and not shift:
        # Even with RCX as the base, the memory contents and CL are
        # independent inputs. No reduced constant or one-bit rule occurs.
        assert len(support) == 2 and ident == 0
    return support, ident


def matches(entries, raw, reg, width, memory=False):
    value = int.from_bytes(raw, "big")
    names = "Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15".split()
    for mask, patterns in entries[len(raw)].items():
        for index, row, checks in patterns.get(value & mask, ()):
            if any(not valid[sum(((value >> bit) & 1) << j for j, bit in enumerate(pos))]
                   for pos, valid in checks):
                continue
            if row["parts"]:
                part, = row["parts"]
                positions = [i for i, bit in enumerate(row["bits"]) if bit == {"Part": 0}]
                expected = [0, 1] if width == 8 and not memory else [0, 1, 2]
                if len(raw) == 3:
                    expected = [0, 1, 2, 16]
                assert positions == expected
                index_bits = sum(((value >> bit) & 1) << p for p, bit in enumerate(positions))
                assert part["mapping"]["Register"]["mapping"][index_bits] == {"GpReg": names[reg]}
            else:
                assert reg == 1 and width != 8
            yield index, row


def registers(memory=False):
    for width in (8, 32, 64):
        for reg in range(16):
            if memory and reg % 8 in (4, 5):
                continue
            prefix = 0x40 | (8 if width == 64 else 0) | (reg >> 3)
            rex = b"" if prefix == 0x40 and (memory or width != 8 or reg < 4) else bytes([prefix])
            yield width, rex, reg % 8, reg, not memory and reg == 1
    if memory:
        return
    # AH..BH use bytes 1 of RAX..RBX, including CH distinct from CL.
    for reg in range(4):
        yield 8, b"", reg + 4, reg, False


def compare(model, entries, record, memory=False):
    import sys

    rows, seen = {}, set()
    count = gaps = 0
    for width, rex, rm, reg, alias in registers(memory):
        bits = 6 if width == 64 else 5
        for group in range(4):
            modrm = (0 if memory else 0xc0) + group * 8 + rm
            raw = rex + bytes([0xd2 if width == 8 else 0xd3, modrm])
            found = list(matches(entries, raw, reg, width, memory))
            assert int(memory) <= len(found) <= 1, (model, raw, found)
            for n in range(2, 1 << bits):
                if width == 8 and group >= 2 and n % 9 == 0:
                    continue
                evidence = None
                if found:
                    (index, row), = found
                    if (index, n) not in rows:
                        rows[index, n] = terms(row, width, n, memory)
                    evidence = rows[index, n]
                    seen.add(index)
                for cl in range(n, 256, 1 << bits):
                    pair = []
                    if evidence is None:
                        flags = 2
                        gaps += 1
                    else:
                        support, flags = evidence
                        for bit in support:
                            if alias and bit < 8:
                                flags ^= (cl >> bit) & 1
                            else:
                                pair.append(bit + 1)
                        count += 1
                    pair.extend([0] * (2 - len(pair)))
                    sys.stdout.buffer.write(record.pack(15 + model, len(raw), *pair, cl, flags) + raw)
    if memory:
        missing = {index for (index, _), result in rows.items() if result is None}
        assert missing == ({52434} if model == 1 else set())
        assert len(seen) == 20 and len(rows) == 716
        assert count + gaps == 34368 and gaps == (1440 if model == 1 else 0)
        print("CL memory", model, len(seen), "rows,", count, "observations,", gaps, "gaps", file=sys.stderr)
        return
    print("CL model", model, len(seen), "rows,", count, "observations,", gaps, "gaps", file=sys.stderr)
    assert len(seen) == (32, 29, 32, 32, 32)[model]
    assert count + gaps == 49472
    assert gaps == (0, 4464, 864, 0, 0)[model]
