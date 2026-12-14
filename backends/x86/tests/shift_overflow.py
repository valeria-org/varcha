"""Prove the published C0/C1 and D2/D3 shift expressions.

Rows can read just part of a register or a memory value. Preserve the byte
offset and the source encoding before reducing each expression to a bit mask.
Record tags 35..39 hold up to two one-based OF operand bit positions. The
high byte of the final field contains the outgoing CF source mask.
"""
import sys

import auxiliary
import rotate_cl


def terms(row, width, memory, high, check_base, wide_expression, *, carry=None):
    flow = row["dataflows"]
    assert not flow["found_dependent_bytes"]
    assert len(flow["addresses"]["memory"]) == 1 + memory
    fields = row["parts"]
    part = fields[-1]["mapping"]["Register"]
    bits = row["bits"]
    rex = len(bits) == 32
    if memory:
        positions = [8, 9, 10, 24] if rex else [8, 9, 10]
        check_base(row, flow["addresses"]["memory"][1], len(fields) - 1, positions)
    else:
        regs = "Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15".split()
        positions = [8, 9, 10, 24] if rex else ([8, 9] if width == 8 else [8, 9, 10])
        assert [j for j, b in enumerate(bits) if b == {"Part": len(fields) - 1}] == positions
        assert [r["GpReg"] for r in part["mapping"]] == regs[:1 << len(positions)]
        if width == 8 and not rex:
            assert bits[10] == {"Fixed": int(high)}
    flag = 0 if carry is not None else 5
    (idx, output), = [(k, out) for k, out in enumerate(flow["outputs"])
                      if out["target"].get("Reg") == [
                          {"GpReg": "RFlags"}, {"start_byte": flag, "end_byte": flag}]]
    expr = output["computation"]
    assert expr and expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"
    args = output["inputs"]["inputs"]
    sources = []
    if args:
        arg = args[0]
        if memory:
            access, span = arg["Dest"]["Mem"]
            assert access == 1
        else:
            reg, span = arg["Dest"]["Reg"]
            assert reg == {"GpReg": "Rax"}
            assert {"InputForOutput": {"output_index": idx, "input_index": 0}} in part["locations"]
        lo = 8 * (span["start_byte"] - high)
        hi = 8 * (span["end_byte"] + 1 - high)
        assert 0 <= lo < hi <= width
        sources.append([frozenset([1 << j]) for j in range(lo, hi)])
    if len(args) > 1:
        # Some byte CF expressions consume the five-bit immediate.
        # Check its field and location before substituting the count.
        assert args[1:] == [{"Imm": 0}] and carry is not None and width == 8
        assert bits[:8] == [{"Part": 0}] * 5 + ["DontCare"] * 3
        imm = fields[0]["mapping"]["Imm"]
        assert imm["bits"] is None and fields[0]["size"] == 5
        assert {"InputForOutput": {"output_index": idx, "input_index": 1}} in imm["locations"]
        sources.append(carry)
    assert all(a.get("Input", {}).get("index", 0) < len(sources) or "Const" in a
               for a in expr["arg_interpretation"])
    return wide_expression(expr, sources, 0 if memory else None, shift=True)


def compare(model, entries, record, check_base, wide_expression, literal):
    cache = {}
    carry_cache = {}
    cleared = set()
    outgoing = {1: 0, 128: 0}
    counts = [0, 0, 0]
    for memory in (False, True):
        for width, rex, rm, reg, _ in rotate_cl.registers(memory):
            high = not memory and width == 8 and not rex and reg != rm
            for group in range(4, 8):
                mr = (0 if memory else 0xc0) | (group << 3) | rm
                for imm in range(256):
                    n = imm % (64 if width == 64 else 32)
                    if n < 2:
                        continue
                    raw = rex + bytes([0xc0 + (width != 8), mr, imm])
                    matches, carry = set(), set()
                    for index, row in auxiliary.matching(entries, raw, width if memory else 0):
                        # No archived OF expression here takes a variable
                        # immediate as an input. Fixed bits and part constraints
                        # already selected its row for this specific count.
                        if index not in cache:
                            cache[index] = (width, memory, high, terms(
                                row, width, memory, high, check_base, wide_expression))
                        assert cache[index][:3] == (width, memory, high)
                        matches.add(cache[index][3])
                        if width == 8 and group != 7 and n >= 8:
                            if (index, n) not in carry_cache:
                                carry_cache[index, n] = terms(
                                    row, width, memory, high, check_base, wide_expression,
                                    carry=literal(n, 5))
                            carry.add(carry_cache[index, n])
                    mask = 0
                    if carry:
                        bits, = carry
                        assert bits == ((8 if group == 5 else 1,) if n == 8 else ())
                        if bits:
                            mask = 1 << (bits[0] - 1)
                            outgoing[mask] += 1
                        else:
                            cleared.add(raw)
                    result, = matches
                    counts[len(result)] += 1
                    a, b = result + (0,) * (2 - len(result))
                    sys.stdout.buffer.write(record.pack(
                        35 + model, len(raw), a, b, width, memory | (mask << 8)) + raw)
    assert len(cache) == (609 if model < 3 else 509)
    assert counts == ([54464, 512, 30400] if model < 3 else [21344, 21344, 42688])
    assert len({index for index, n in carry_cache}) == (50 if model < 3 else 10)
    assert len(cleared) == 17664 and outgoing == {1: 512, 128: 256}
    print("C0/C1 OF", model, len(cache), "rows, terms 0/1/2", counts, file=sys.stderr)
    print("C0 CF", model, len(cleared), "cleared,", sum(outgoing.values()), "symbolic", file=sys.stderr)
    return cleared


def compare_variable(model, entries, record, check_base):
    """Tags 40..44 carry OF terms, the full count byte and status bits.

    Bit 0 inverts OF, bit 1 marks a gap, bit 2 says CF is known and bit 3
    is the value of CF. CF is undefined only for SHL/SHR at byte counts
    8..31. The high byte gives the unresolved outgoing CF source mask.
    """
    cache = {}
    seen = set()
    for memory in (False, True):
        total = gaps = known = unresolved = 0
        for width, rex, rm, reg, alias in rotate_cl.registers(memory):
            limit = 64 if width == 64 else 32
            for group in range(4, 8):
                mr = (0 if memory else 0xc0) | (group << 3) | rm
                raw = rex + bytes([0xd2 + (width != 8), mr])
                found = list(rotate_cl.matches(entries[memory], raw, reg, width, memory))
                assert int(memory) <= len(found) <= 1
                if found:
                    (index, row), = found
                    if memory and index not in seen:
                        address = row["dataflows"]["addresses"]["memory"][1]
                        check_base(row, address, 0, [0, 1, 2, 16] if rex else [0, 1, 2])
                    seen.add(index)
                for n in range(2, limit):
                    of = cf = None
                    if found:
                        if (index, n) not in cache:
                            of = rotate_cl.terms(row, width, n, memory, shift=True)
                            if width == 8 and group != 7 and n >= 8:
                                cf = rotate_cl.terms(row, width, n, memory, shift=True, flag=0)
                                assert (of is None) == (cf is None)
                                if cf:
                                    bit = 7 if group == 5 else 0
                                    assert cf == ([bit] if n == 8 else [], 0)
                            cache[index, n] = of, cf
                        of, cf = cache[index, n]
                    for cl in range(n, 256, limit):
                        pair = []
                        if of is None:
                            status = 2
                            gaps += 1
                        else:
                            total += 1
                            support, status = of
                            for bit in support:
                                assert bit < width
                                if alias and bit < 8:
                                    status ^= (cl >> bit) & 1
                                else:
                                    pair.append(bit + 1)
                            if cf:
                                bits, value = cf
                                if bits and not alias:
                                    status |= 1 << (8 + bits[0])
                                    unresolved += 1
                                else:
                                    for bit in bits:
                                        value ^= (cl >> bit) & 1
                                    status |= 4 | (value << 3)
                                    known += 1
                        pair.extend([0] * (2 - len(pair)))
                        sys.stdout.buffer.write(record.pack(40 + model, len(raw), *pair, cl, status) + raw)
        assert total + gaps == (34944 if memory else 50432)
        assert unresolved == ((288, 240, 288, 288, 144) if memory else (456, 456, 456, 456, 408))[model]
        print("D2/D3 shift", model, "memory" if memory else "register",
              total, "OF,", gaps, "gaps,", known, "CF,", unresolved, "CF symbolic", file=sys.stderr)
    missing = {index for (index, _), (of, _) in cache.items() if of is None}
    assert len(missing) == (0, 6, 0, 0, 14)[model]
    assert len(seen) == (36 if model == 1 else 39)
    print("D2/D3 rows", model, len(seen), len(cache), file=sys.stderr)
