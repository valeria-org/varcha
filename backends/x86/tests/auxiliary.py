"""Cross-check auxiliary carry on register logic and implicit/CL shifts.

Uses only the published synthesis data parsed in liblisa.py. Output tags
20..24 identify register tests, 25..29 direct memory. Count 256 means no CL.
30..34 identify double shifts by CL with width and memory operands. The
high byte of the final field selects the archive's proved OF rule.
"""
import re
import sys

import double_shift
import rotate_cl


FORMS = re.compile(r"(?:4.)?(?:D[0-3][EF]|(?:0[89AB]|[23][0-3]|8[45])[C-F])[0-9A-F]")


def logic_registers():
    """Both operand orders and TEST. AH..BH require no REX on either input."""
    for op in (0x08, 0x09, 0x0a, 0x0b, 0x20, 0x21, 0x22, 0x23,
               0x30, 0x31, 0x32, 0x33, 0x84, 0x85):
        for width in ((32, 64) if op & 1 else (8,)):
            for rm in range(16):
                for reg in range(16):
                    rex = 0x40 | (8 if width == 64 else 0) | (reg >> 3) << 2 | (rm >> 3)
                    tail = bytes([op, 0xc0 | (reg & 7) << 3 | (rm & 7)])
                    if rex == 0x40:
                        yield tail
                        if width != 8 or max(rm, reg) < 4:
                            continue
                    yield bytes([rex]) + tail


def shift_registers(op):
    for width, rex, rm, reg, _ in rotate_cl.registers():
        for group in range(4, 8):
            yield rex + bytes([op + (width != 8), 0xc0 | group << 3 | rm]), width, reg


def auxiliary(row):
    flow = row["dataflows"]
    assert not flow["found_dependent_bytes"]
    instr = flow["addresses"]["instr"]
    memory = MEMORY.fullmatch(instr) or (DOUBLE.fullmatch(instr) and int(instr[-2:], 16) < 64)
    assert len(flow["addresses"]["memory"]) == (2 if memory else 1)
    output, = (o for o in flow["outputs"] if o["target"].get("Reg") ==
               [{"GpReg": "RFlags"}, {"start_byte": 2, "end_byte": 2}])
    return output


def fixed(row):
    output = auxiliary(row)
    ops = output["computation"]["expr"]["ops"]
    assert ops in ([{"Const": 0}], [{"Const": 1}])
    return ops[0]["Const"]


def variable(row, width):
    """Prove no hidden dependence on upper RCX bits or incoming AF."""
    output = auxiliary(row)
    expr = output["computation"]
    if expr is None:
        return None
    assert expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"
    shift, prior = [d["Dest"]["Reg"] for d in output["inputs"]["inputs"]]
    assert prior == [{"GpReg": "RFlags"}, {"start_byte": 2, "end_byte": 2}]
    assert shift[0] == {"GpReg": "Rcx"} and shift[1]["start_byte"] == 0
    size = 8 * (shift[1]["end_byte"] + 1)
    assert size in (8, width)
    bits = 6 if width == 64 else 5
    results = []
    for count in range(1 << bits):
        rotate_cl.reset()
        source = rotate_cl.literal(count, bits) + [rotate_cl.var(i) for i in range(bits, size)]
        af = rotate_cl.var(65)
        value = rotate_cl.evaluate(expr, [source, [af]])
        if count:
            assert value in (0, 1)
        else:
            assert value == af
        results.append(value if count else None)
    return results


MEMORY = re.compile(r"(?:4.)?(?:D[0-3][23].|C[01][23]...)")


def direct(op):
    for width in (8, 32, 64):
        for base in range(16):
            if (base & 7) in (4, 5):
                continue  # would need SIB or displacement
            rex = 0x40 | (8 if width == 64 else 0) | (base >> 3)
            for group in range(4, 8):
                prefix = b"" if rex == 0x40 else bytes([rex])
                raw = prefix + bytes([op + (width != 8), (group << 3) | (base & 7)])
                yield raw, group, width


def matching(entries, raw, width):
    value = int.from_bytes(raw, "big")
    for mask, patterns in entries[len(raw), width // 8].items():
        for index, row, checks in patterns.get(value & mask, ()):
            if any(not valid[sum(((value >> bit) & 1) << j for j, bit in enumerate(pos))]
                   for pos, valid in checks):
                continue
            yield index, row


DOUBLE = re.compile(r"(?:4.)?0FA[5D](?:[0-3]|[C-F]).")


def double_words():
    """Both directions, r/m32 or r/m64, CL and the minimum REX."""
    for width in (32, 64):
        for memory in (False, True):
            for dst in range(16):
                if memory and (dst & 7) in (4, 5):
                    continue
                for src in range(16):
                    rex = 0x40 | (width == 64) << 3 | (src >> 3) << 2 | dst >> 3
                    prefix = b"" if rex == 0x40 else bytes([rex])
                    modrm = (0 if memory else 0xc0) | (src & 7) << 3 | (dst & 7)
                    for op in (0xa5, 0xad):
                        yield prefix + bytes([15, op, modrm]), width, memory


def double_af(row, width):
    """Prove the AF inputs are independent of any mapped register fields."""
    flow = row["dataflows"]
    af = auxiliary(row)
    if af["computation"] is None:
        return None
    target = flow["outputs"].index(af)
    for part in row["parts"]:
        for location in part["mapping"]["Register"]["locations"]:
            assert location.get("Output") != target
            assert location.get("InputForOutput", {}).get("output_index") != target
    results = variable(row, width)
    # variable() also checks preservation on zero with symbolic upper bits.
    assert len(set(results[1:])) == 1
    return results[1]


def compare_double(model, entries, record, check_base):
    """One result per encoding. Rust checks every concrete CL and unknown CL."""
    rows, proofs = {}, {}
    complete = incomplete = overlap = 0
    for raw, width, memory in double_words():
        _, dst, src, _ = double_shift.fields(raw)
        shape = width, memory, not memory and dst == 1, src == 1, not memory and dst == src
        results, overflow = set(), set()
        for index, row in matching(entries, raw, width if memory else 0):
            if index not in rows:
                rows[index] = double_af(row, width)
            results.add(rows[index])
            key = index, shape
            if key not in proofs:
                proofs[key] = double_shift.cl_overflow(row, *shape, check_base)
            overflow.add(proofs[key])
        assert results and not {0, 1} <= results
        if None in results:
            if len(results) > 1:
                assert model == 4 and raw == bytes.fromhex("480fadc9")
                overlap += 1
            incomplete += 1
            yes = no = 0
        else:
            assert raw[-2] == 0xad
            complete += 1
            value, = results
            yes, no = 16 * value, 16 * (1 - value)
        assert not {1, 2} <= overflow
        rule = 0 if 0 in overflow else overflow.pop()
        assert not rule or (yes or no) and raw[-2] == 0xad
        sys.stdout.buffer.write(record.pack(30 + model, len(raw), yes, no, width, memory | rule << 8) + raw)
    assert len({k for (k, _), v in proofs.items() if v}) == (10, 7, 8, 14, 3)[model]
    assert len(rows) == 30
    assert sum(v is not None for v in rows.values()) == (11, 7, 8, 15, 3)[model]
    assert overlap == int(model == 4)
    assert complete + incomplete == 1792
    print("SHRD CL", model, complete, "complete,", incomplete - 896, "gaps,",
          "SHLD CL 896 gaps", file=sys.stderr)


def compare_memory(model, entries, record, outputs, cleared_cf):
    """Test direct memory independently of all register rules."""
    def send(raw, yes, no, count=256):
        sys.stdout.buffer.write(record.pack(25 + model, len(raw), yes, no, count, 0) + raw)

    immediates = {}
    total = 0
    for prefix, group, width in direct(0xc0):
        for imm in range(256):
            count = imm % (64 if width == 64 else 32)
            if not count:
                continue
            raw = prefix + bytes([imm])
            flags = 16
            if group == 7 and count > 1:
                flags |= 2048
            elif model < 3 and group != 7:
                if width == 8 and count > 8:
                    flags |= 2049
                if group == 5 and count > 1:
                    flags |= 2048
            results = set()
            for index, row in matching(entries, raw, width):
                if index not in immediates:
                    immediates[index] = outputs(row, model)
                results.add(tuple(value & flags for value in immediates[index]))
            assert len(results) == 1
            yes, no, kept, derived = results.pop()
            assert yes | no == flags and not kept and not derived
            send(raw, yes, no | int(raw in cleared_cf))
            total += 1
    assert total == 35904
    assert len(immediates) == (303, 303, 303, 259, 259)[model]

    used = set()
    for raw, _, width in direct(0xd0):
        (index, row), = matching(entries, raw, width)
        used.add(index)
        value = fixed(row)
        send(raw, value * 16, (1 - value) * 16)
    assert len(used) == 15

    rows = {}
    verified = missing = preserved = 0
    for raw, _, width in direct(0xd2):
        (index, row), = matching(entries, raw, width)
        if index not in rows:
            rows[index] = variable(row, width)
        for cl in range(256):
            count = cl % (64 if width == 64 else 32)
            if not count:
                preserved += 1
            elif rows[index]:
                verified += 1
            else:
                missing += 1
            af = rows[index][count] if rows[index] else None
            send(raw, 16 if af == 1 else 0, 16 if af == 0 else 0, cl)
    assert len(rows) == 15 and sum(v is not None for v in rows.values()) == (15, 12, 15, 15, 7)[model]
    assert missing == (0, 9024, 0, 0, 22464)[model]
    assert verified + missing == 35904 and preserved == 960
    print("Memory shifts", model, total, "immediate, 144 implicit,",
          verified, "CL,", missing, "gaps", file=sys.stderr)


def compare(model, entries, record):
    def send(raw, af, count=256):
        yes = 16 if af == 1 else 0
        no = 16 if af == 0 else 0
        sys.stdout.buffer.write(record.pack(20 + model, len(raw), yes, no, count, 0) + raw)

    used = set()
    total = gaps = 0
    for raw in logic_registers():
        value = int.from_bytes(raw, "big")
        results = set()
        for mask, patterns in entries[len(raw)].items():
            for index, row, checks in patterns.get(value & mask, ()):
                if any(not valid[sum(((value >> bit) & 1) << j for j, bit in enumerate(pos))]
                       for pos, valid in checks):
                    continue
                used.add(index)
                results.add(fixed(row))
        assert len(results) <= 1
        gaps += not results
        total += 1
        send(raw, results.pop() if results else None)
    assert total == 5712 and gaps == (0, 256, 0, 0, 0)[model]
    assert len(used) == (65, 63, 64, 64, 65)[model]

    used.clear()
    for raw, width, reg in shift_registers(0xd0):
        (index, row), = rotate_cl.matches(entries, raw, reg, width)
        used.add(index)
        send(raw, fixed(row))
    assert len(used) == 18

    rows = {}
    seen = set()
    verified = missing = preserved = 0
    for raw, width, reg in shift_registers(0xd2):
        found = list(rotate_cl.matches(entries, raw, reg, width))
        assert len(found) <= 1
        results = None
        if found:
            (index, row), = found
            if (index, width) not in rows:
                rows[index, width] = variable(row, width)
            results = rows[index, width]
            if results:
                seen.add(index)
        for cl in range(256):
            count = cl % (64 if width == 64 else 32)
            if not count:
                preserved += 1
            elif results:
                verified += 1
            else:
                missing += 1
            send(raw, results[count] if results else None, cl)
    assert len(rows) == (24, 21, 24, 24, 24)[model]
    assert len(seen) == (24, 18, 24, 24, 18)[model]
    assert missing == (0, 7020, 0, 0, 15444)[model]
    assert verified + missing == 51840 and preserved == 1408
    print("AF model", model, total - gaps, "logic, 208 implicit,",
          verified, "CL,", gaps + missing, "gaps", file=sys.stderr)
