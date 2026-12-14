"""Prove undefined OF in the published immediate and CL double shifts.

The two one-based term positions occupy a byte each. 1..64 designate the
original destination, 65..128 the source. When both operands are the same
register, normalize the two roles to one set of variables.
"""
import rotate_cl as b


NAMES = "Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15".split()


def fields(raw):
    """Minimum-REX opcode and ModRM bytes, without any immediate."""
    rex = raw[0] if len(raw) == 4 else 0
    w = 64 if rex & 8 else 32
    dst = (raw[-1] & 7) + ((rex & 1) << 3)
    src = ((raw[-1] >> 3) & 7) + ((rex & 4) << 1)
    return w, dst, src, raw[-1] < 0x40


def positions(row, count, alias, check_base):
    flow = row["dataflows"]
    assert not flow["found_dependent_bytes"]
    raw = bytes.fromhex(flow["addresses"]["instr"])
    width, dst, src, memory = fields(raw[:-1])
    assert raw[-4:-2] in (b"\x0f\xa4", b"\x0f\xac")
    assert len(flow["addresses"]["memory"]) == 1 + memory
    (idx, output), = [(k, out) for k, out in enumerate(flow["outputs"])
                      if out["target"].get("Reg") == [
                          {"GpReg": "RFlags"}, {"start_byte": 5, "end_byte": 5}]]
    expr = output["computation"]
    if expr is None:
        return 0
    assert expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"

    # Validate which field selects each operand, including narrower rows
    # overlapping the complete ModRM mappings. Some are fixed self-shifts.
    registers = {}
    imm = None
    for part, field in enumerate(row["parts"]):
        pos = [j for j, spec in enumerate(row["bits"]) if spec == {"Part": part}]
        mapping = field["mapping"]
        if "Imm" in mapping:
            assert part == 0
            immediate_bits = 5 if width == 32 else 6
            # One i9-13900-E displacement row represents counts 49..63
            # with a four-bit variable and fixed high bits 11.
            if pos == [0, 1, 2, 3]:
                assert width == 64 and memory and raw[-3] == 0xac
                assert row["bits"][4:6] == [{"Fixed": 1}] * 2 and 48 < count < 64
                immediate_bits = 4
            assert pos == list(range(immediate_bits))
            imm = mapping["Imm"]
            assert imm["bits"] is None
            continue
        source = pos[0] == 11
        if source:
            assert pos in ([11, 12, 13], [11, 12, 13, 34])
        else:
            assert pos in ([8, 9], [8, 9, 10], [8, 9, 10, 32])
        reg = mapping["Register"]
        registers[source] = reg["locations"]
        base = src if source else dst
        if not source and memory:
            check_base(row, flow["addresses"]["memory"][1], part, pos, invert=base)
        else:
            assert reg["mapping"] == [{"GpReg": NAMES[base ^ n]} for n in range(1 << len(pos))]
    if memory and False not in registers:
        data = flow["addresses"]["memory"][1]
        assert data["inputs"]["inputs"] == [
            {"Dest": {"Reg": [{"GpReg": NAMES[dst]}, {"start_byte": 0, "end_byte": 7}]}}]
        for j, term in enumerate(data["calculation"]["terms"]):
            assert term == {"primary": {"shift": {"right": 0, "mult": int(j == 0)}, "size": "U64"},
                            "second_use": None}

    b.reset()
    args, memory_index = [], None
    for j, operand in enumerate(output["inputs"]["inputs"]):
        location = {"InputForOutput": {"output_index": idx, "input_index": j}}
        if "Imm" in operand:
            assert operand == {"Imm": 0} and location in imm["locations"]
            args.append(b.literal(count, immediate_bits))
            continue
        data = operand["Dest"]
        if "Mem" in data:
            index, span = data["Mem"]
            assert index == 1 and memory and memory_index is None
            memory_index = j
            source = False
        else:
            reg, span = data["Reg"]
            if registers:
                source, = [s for s, locations in registers.items() if location in locations]
                assert source or not memory
            else:
                assert not memory and alias and dst == src
                source = False
            assert reg == {"GpReg": NAMES[src if source else dst]}
        start, end = span["start_byte"] * 8, (span["end_byte"] + 1) * 8
        assert 0 <= start < end <= width
        offset = 64 if source and not alias else 0
        args.append([b.var(offset + j) for j in range(start, end)])

    # Read the zero-input path and prove equivalence of the entire diagram
    # to the two inferred XOR terms. Reject any other Boolean function.
    value = b.evaluate(expr, args, memory_index)
    terms, ident = [], value
    while ident >= 2:
        bit, ident, _ = b.nodes[ident]
        terms.append(99 - bit)
    low, high = sorted(terms)
    assert ident == 0 and value == b.xor(b.var(low), b.var(high))
    return (low + 1) | ((high + 1) << 8)


def cl_overflow(row, width, memory, d_rcx, s_rcx, alias, check_base):
    """0 incomplete, 1 first sign change, 2 final sign change."""
    flow = row["dataflows"]
    assert not flow["found_dependent_bytes"]
    assert len(flow["addresses"]["memory"]) == 1 + memory
    (idx, output), = [(k, out) for k, out in enumerate(flow["outputs"])
                      if out["target"].get("Reg") == [
                          {"GpReg": "RFlags"}, {"start_byte": 5, "end_byte": 5}]]
    expr = output["computation"]
    if expr is None:
        return 0
    assert not output["unobservable_external_inputs"]
    assert expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"

    # Validate which fixed and variable fields select RCX and the two
    # original inputs. A memory base of RCX does not alias the loaded value.
    raw = bytes.fromhex(flow["addresses"]["instr"])
    assert raw[-3:-1] == b"\x0f\xad"
    w, dst, src, mem = fields(raw)
    assert w == width and mem == memory
    registers = {}
    for part, field in enumerate(row["parts"]):
        pos = [j for j, spec in enumerate(row["bits"]) if spec == {"Part": part}]
        source = pos[0] == 3
        assert source not in registers and (src if source else dst) == 0
        if source:
            assert pos in ([3, 4, 5], [3, 4, 5, 26])
        else:
            assert pos in ([0, 1, 2], [0, 1, 2, 24])
        reg = field["mapping"]["Register"]
        registers[source] = reg["locations"]
        if not source and memory:
            check_base(row, flow["addresses"]["memory"][1], part, pos)
        else:
            assert len(reg["mapping"]) == 1 << len(pos)
            for k, target in enumerate(reg["mapping"]):
                assert target == {"GpReg": NAMES[k]} or k == 1 and target is None
    if True not in registers:
        assert src == 1 and s_rcx
    if False not in registers:
        assert not memory and dst == 1 and d_rcx

    # Verify the exact data slices before interpreting the expression.
    roles, memory_index = [], None
    for j, operand in enumerate(output["inputs"]["inputs"]):
        loc = {"InputForOutput": {"output_index": idx, "input_index": j}}
        fields_used = [s for s, locations in registers.items() if loc in locations]
        data = operand["Dest"]
        if "Mem" in data:
            assert memory and not fields_used and memory_index is None
            assert data["Mem"] == [1, {"start_byte": 0, "end_byte": width // 8 - 1}]
            memory_index = j
            roles.append("dst")
            continue
        reg, span = data["Reg"]
        key = reg["GpReg"]
        start, end = span["start_byte"], span["end_byte"]
        if key == "RFlags":
            assert not fields_used and start == end == 5
            roles.append("prior")
        elif key == "Rcx":
            assert not fields_used and start == 0
            assert end == 0 or (end + 1) * 8 == width and (s_rcx or d_rcx)
            roles.append("cl" if end == 0 else "rcx")
        else:
            source, = fields_used
            assert source or not memory
            assert key == "Rax" and start == 0 and (end + 1) * 8 == width
            roles.append("src" if source else "dst")

    first_step = last_step = True
    bits = 6 if width == 64 else 5
    for n in range(width):
        b.reset()
        # Branch on the remaining RCX bits from low to high before the
        # independent data bits. This keeps the decision diagrams small.
        rcx = b.literal(n, bits) + [b.var(191 - j) for j in range(bits, width)]
        d = rcx if d_rcx else [b.var(j) for j in range(width)]
        s = d if alias else rcx if s_rcx else [b.var(64 + j) for j in range(width)]
        prior = b.var(193)
        inputs = dict(dst=d, src=s, cl=rcx[:8], rcx=rcx, prior=[prior])
        value = b.evaluate(expr, [inputs[r] for r in roles], memory_index)
        if n == 0:
            assert value == prior
        elif n == 1:
            assert value == b.xor(d[-1], s[0])
        else:
            first_step &= value == b.xor(d[-1], s[0])
            last_step &= value == b.xor(s[n - 1], s[n - 2])
    assert first_step != last_step
    return 1 if first_step else 2


def compare(rows, indexes, cache, raw, check_base):
    width, dst, src, memory = fields(raw[:-1])
    n = raw[-1] % width
    if n < 2:
        return None
    alias = not memory and dst == src
    answers = set()
    for index in indexes:
        key = index, n, alias
        if key not in cache:
            cache[key] = positions(rows[index], n, alias, check_base)
        answers.add(cache[key])
    # Never infer an output from a narrower complete row if a matching
    # broader row lacks an OF computation.
    if 0 in answers:
        return 0
    answer, = answers
    return answer
