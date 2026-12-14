"""Read the pinned libLISA dataset and stream flag evidence to measured_flags.rs.

No generated tables, disassembler or CPU execution. The caller supplies the
published archive and a 7-Zip reader. See ../FLAGS.md for reproduction.
"""

import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

import auxiliary
import double_shift
import double_displacement
import rotate_cl
import shift_overflow


DIGEST = "da83bdac3f3ba4cb9e86335896d24f7fefa27b6b0f5cb7b1d14545e079753ff9"
# Solid archive order, uncompressed byte count and JSON encoding count.
FILES = (
    ("amd-3900x", 1674724545, 118025),
    ("amd-7700x", 1673180863, 118019),
    ("i9-13900-e", 1676571971, 118135),
    ("i9-13900-p", 1672872247, 117605),
    ("intel-xeon-silver-4110", 1666322158, 117229),
)
FLAGS = (1, 4, 16, 64, 128, 2048)  # libLISA flag-byte order
STATUS = sum(FLAGS)
BIT_FLAGS = STATUS & ~(1 | 64)
ROW = struct.Struct("<BBHHHH")
# Coarse prefilter on the representative instruction, before inspecting
# variable bit positions, mapping constraints, outputs and register aliases.
FORMS = re.compile(
    rb"(?:4.)?(?:0F(?:A[345B-D]|B[3ABCD])|F[67]|80|83|0[89ABC]|[23][0-4]|8[45]|A8|C[01]|D[23][01CD]|D[0-3][23EF])|C402(?:00|80)F[2357]"
)


def byte_registers():
    """Unprefixed AL..BH, mandatory REX for SPL..DIL and R8B..R15B."""
    for rex, first in ((b"", 0), (b"\x40", 4), (b"\x41", 0)):
        for rm in range(first, 8):
            yield rex, rm


def shifts(model, width, rex, rm):
    """Select the bits to compare. Their values come from the archive."""
    for group in (4, 5, 6, 7):
        prefix = rex + bytes([0xc0 if width == 8 else 0xc1, 0xc0 + group * 8 + rm])
        for imm in range(256):
            count = imm % (64 if width == 64 else 32)
            if not count:
                continue
            flags = 16
            if group == 7 and count > 1:
                flags |= 2048
            if model < 3 and group != 7:
                if width == 8 and count > 8:
                    flags |= 2048 | 1
                if group == 5 and count > 1:
                    flags |= 2048
            yield prefix + bytes([imm]), flags


def bmi(w, source, mode):
    """The r/m field selects a register or a direct 64-bit base."""
    prefix = 0xe2 - (source >> 3) * 32
    rm = mode + (source & 7)
    for v in range(16):
        fields = w * 128 + (15 - v) * 8
        for group in (1, 2, 3):
            yield bytes([0xc4, prefix, fields, 0xf3, group * 8 + rm]), 16 | 4
        for dest in range(16):
            vex = [0xc4, prefix - (dest >> 3) * 128, fields]
            modrm = (dest & 7) * 8 + rm
            for op in (0xf2, 0xf5, 0xf7):
                flags = 16 | 4 | (128 if op == 0xf7 else 0)
                yield bytes([*vex, op, modrm]), flags


def candidates(model):
    """Canonical long-mode encodings and undefined bits under comparison."""
    for width in (32, 64):
        w = int(width == 64)
        for a in range(16):
            for b in range(16):
                rex = bytes([0x40 + w * 8 + (a >> 3) + (b >> 3) * 4])
                if rex == b"\x40":
                    rex = b""
                rm = 0xc0 + (b & 7) * 8 + (a & 7)
                for op in (0xa3, 0xab, 0xb3, 0xbb):
                    yield rex + bytes([15, op, rm]), BIT_FLAGS
                if model == 0:
                    for op in (0xbc, 0xbd):
                        yield rex + bytes([15, op, rm]), STATUS & ~64
                for op in (0xa4, 0xac):
                    for count in range(256):
                        if count % width:
                            yield rex + bytes([15, op, rm, count]), 16
            rex = bytes([0x40 + w * 8 + (a >> 3)]) if w or a >= 8 else b""
            yield from shifts(model, width, rex, a & 7)
            for group in (4, 5, 6, 7):
                for imm in range(256):
                    yield rex + bytes([15, 0xba, 0xc0 + group * 8 + (a & 7), imm]), BIT_FLAGS
            for group in (1, 4, 6):
                for imm in range(256):
                    yield rex + bytes([0x83, 0xc0 + group * 8 + (a & 7), imm]), 16
            yield from bmi(w, a, 0xc0)
            if a not in (0, 2):
                for group in (6, 7):
                    if model == 1 and w and group == 6:
                        continue
                    yield rex + bytes([0xf7, 0xc0 + group * 8 + (a & 7)]), STATUS
    for rex, rm in byte_registers():
        yield from shifts(model, 8, rex, rm)
        if rex or rm not in (0, 4):  # Exclude AL and AH.
            for group in (6, 7):
                yield rex + bytes([0xf6, 0xc0 + group * 8 + rm]), STATUS
    for a in range(16):
        rex = bytes([0x40 + (a >> 3)]) if a >= 4 else b""
        for imm in range(256):
            for group in (1, 4, 6):
                yield rex + bytes([0x80, 0xc0 + group * 8 + (a & 7), imm]), 16
            yield rex + bytes([0xf6, 0xc0 + (a & 7), imm]), 16
    for op in (0x0c, 0x24, 0x34, 0xa8):
        for imm in range(256):
            yield bytes([op, imm]), 16


def additional(model):
    """Canonical register-high immediate logic, then direct [base] forms.

    No requested flags marks an evidence gap verified separately below.
    The third item is the expected data operand width in bytes, zero
    for register-only. Check all immediate patterns, including masked bits.
    """
    for rm in range(4, 8):
        for group in (0, 1, 4, 6):
            for imm in range(256):
                opcode = 0x80 if group else 0xf6
                yield bytes([opcode, 0xc0 | group << 3 | rm, imm]), 16, 0
    for width in (1, 4, 8):
        for base in range(16):
            if base % 8 in (4, 5):  # would need SIB or displacement
                continue
            if width != 1:
                for raw, flags in bmi(int(width == 8), base, 0):
                    yield raw, flags, width
            rex = 0x40 + (width == 8) * 8 + (base >> 3)
            prefix = bytes([rex]) if rex != 0x40 else b""
            rm = base & 7
            for group in (6, 7):
                yield prefix + bytes([0xf6 if width == 1 else 0xf7, group << 3 | rm]), STATUS, width
            for group in ((0, 1, 4, 6) if width == 1 else (1, 4, 6)):
                op = 0xf6 if group == 0 else 0x80 if width == 1 else 0x83
                head = prefix + bytes([op, group << 3 | rm])
                for imm in range(256):
                    yield head + bytes([imm]), 16, width
            if width != 1:
                for group in (4, 5, 6, 7):
                    head = prefix + bytes([15, 0xba, group << 3 | rm])
                    for imm in range(256):
                        yield head + bytes([imm]), BIT_FLAGS, width
            for reg in range(16):
                rr = rex | (reg >> 3) << 2
                need = rr != 0x40 or width == 1 and reg >= 4
                pre = bytes([rr]) if need else b""
                modrm = (reg & 7) << 3 | rm
                for op in (8, 10, 0x20, 0x22, 0x30, 0x32, 0x84):
                    missing = model == 1 and width == 8 and op == 8
                    yield pre + bytes([op + (width != 1), modrm]), 0 if missing else 16, width
                    if width == 1 and base < 8 and 4 <= reg < 8:
                        yield bytes([op, modrm]), 16, width  # AH..BH
                if width == 1:
                    continue
                if model == 0:
                    for op in (0xbc, 0xbd):
                        yield pre + bytes([15, op, modrm]), STATUS & ~64, width
                for op in (0xa3, 0xab, 0xb3, 0xbb):
                    yield pre + bytes([15, op, modrm]), BIT_FLAGS, width
                for op in (0xa4, 0xac):
                    head = pre + bytes([15, op, modrm])
                    for imm in range(256):
                        count = imm % (width * 8)
                        missing = model in (0, 4) and op == 0xac and count > 48
                        if count:
                            yield head + bytes([imm]), 0 if missing else 16, width


def check_base(encoding, data, index, positions, invert=0):
    """A sole unscaled 64-bit base selected by ModRM.rm and optional REX.B or inverted VEX.B."""
    names = "Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15".split()
    mapping = encoding["parts"][index]["mapping"]["Register"]
    assert mapping["locations"] == [{"MemoryAddress": {"memory_index": 1, "input_index": 0}}]
    assert [n for n, b in enumerate(encoding["bits"]) if b == {"Part": index}] == positions
    assert mapping["mapping"] == [None if k % 8 in (4, 5) else {"GpReg": names[k ^ invert]}
                                  for k in range(1 << len(positions))]
    assert data["inputs"]["inputs"] == [
        {"Dest": {"Reg": [{"GpReg": names[invert]}, {"start_byte": 0, "end_byte": 7}]}}]
    for k, term in enumerate(data["calculation"]["terms"]):
        assert term == {"primary": {"shift": {"right": 0, "mult": int(k == 0)}, "size": "U64"},
                        "second_use": None}


def memory_size(encoding):
    accesses = encoding["dataflows"]["addresses"]["memory"]
    if len(accesses) == 1:
        return 0
    if len(accesses) != 2:
        return None
    # One direct ModRM data operand. Exclude SIB, PC-relative and displacement
    # examples. In bit strings the base may have a register bit offset.
    raw = bytes.fromhex(encoding["dataflows"]["addresses"]["instr"])
    pos = int(0x40 <= raw[0] <= 0x4f)
    if raw[pos] in (0x0c, 0x24, 0x34, 0xa8):
        return None
    if raw[pos] == 0xc4:
        if len(raw) != 5:
            return None
        pos = 4
    else:
        pos += 1 + (raw[pos] == 15)
    if raw[pos] >= 0x40 or raw[pos] & 7 in (4, 5):
        return None
    data = accesses[1]
    assert data["kind"] == "InputOutput" and data["alignment"] == 1
    assert data["size"]["start"] == data["size"]["end"]
    assert data["calculation"]["offset"] == 0
    if pos == 4:
        check_base(encoding, data, 0, [0, 1, 2, 29], invert=8)
    return data["size"]["start"]


def encodings(stream, size, expected, displaced):
    """The compact JSON arrays in this exact archive exceed 1.6 GB each."""
    pending = b""
    count = 0
    while size:
        buf = stream.read(min(size, 8 << 20))
        if not buf:
            raise EOFError("incomplete libLISA archive")
        size -= len(buf)
        if not size:
            assert buf[-1:] == b"]"
            buf = buf[:-1] + b',{"bits":['
        rows = (pending + buf).split(b',{"bits":[')
        pending = rows.pop()
        for row in rows:
            index = count
            count += 1
            at = row.index(b'"instr":"') + 9
            if FORMS.match(row, at):
                raw = b'{"bits":[' + row if index else row[1:]
                encoding = json.loads(raw)
                flows = encoding["dataflows"]
                if any(encoding["errors"]):
                    continue
                if any(output["unobservable_external_inputs"] for output in flows["outputs"]):
                    continue
                if double_displacement.length(bytes.fromhex(flows["addresses"]["instr"])):
                    displaced[index] = encoding
                elif memory_size(encoding) is not None:
                    yield index, encoding
    assert count == expected, (count, expected)


def constraints(encoding):
    """libLISA numbers bits least significant first, starting at the last byte."""
    mask = value = 0
    positions = [[] for _ in encoding["parts"]]
    for i, bit in enumerate(encoding["bits"]):
        if bit == "DontCare":
            continue
        if "Fixed" in bit:
            mask |= 1 << i
            value |= bit["Fixed"] << i
        else:
            positions[bit["Part"]].append(i)
    checks = []
    for pos, part in zip(positions, encoding["parts"]):
        mapping = part["mapping"]
        if "Register" in mapping:
            valid = [reg is not None for reg in mapping["Register"]["mapping"]]
        elif mapping["Imm"]["mapping"] is None:
            continue
        else:
            valid = [v == "Valid" for v in mapping["Imm"]["mapping"]["Mapping"]]
        if not all(valid):
            checks.append((pos, valid))
    return mask, value, checks


def bextr_parity(encoding, output, output_index):
    """Prove PF over every start and length, leaving the full data symbolic."""
    flow = encoding["dataflows"]
    assert not flow["found_dependent_bytes"]
    raw = bytes.fromhex(flow["addresses"]["instr"])
    assert raw[:3] in (b"\xc4\x02\x00", b"\xc4\x02\x80")
    assert raw[3:] in (b"\xf7\xc0", b"\xf7\x00")
    # The representative sets VEX.X. Only the canonical variant in
    # this same row is used in the public query.
    assert encoding["bits"][30] == "DontCare"
    width = 64 if raw[2] else 32
    memory = raw[4] == 0
    assert memory_size(encoding) == (width // 8 if memory else 0)

    # R/M supplies the data or address, ModRM.reg the destination and
    # inverted VEX.vvvv the control. memory_size checked any base mapping.
    names = "Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15".split()
    parts = [p["mapping"]["Register"] for p in encoding["parts"]]
    assert len(parts) == 3
    for k, positions in enumerate(([0, 1, 2, 29], [3, 4, 5, 31], [19, 20, 21, 22])):
        assert [i for i, b in enumerate(encoding["bits"]) if b == {"Part": k}] == positions
        if k != 0 or not memory:
            invert = 15 if k == 2 else 8
            assert parts[k]["mapping"] == [{"GpReg": names[n ^ invert]} for n in range(16)]

    rotate_cl.reset()
    data = [rotate_cl.var(i) for i in range(width)]
    controls = [rotate_cl.var(64 + i) for i in range(16)]
    sources = []
    memory_index = None
    for j, src in enumerate(output["inputs"]["inputs"]):
        location = {"InputForOutput": {"output_index": output_index, "input_index": j}}
        mapped = [k for k, p in enumerate(parts) if location in p["locations"]]
        span = {"start_byte": 0, "end_byte": width // 8 - 1}
        if "Mem" in src["Dest"]:
            assert not mapped and memory and src["Dest"]["Mem"] == [1, span]
            memory_index = j
            sources.append(data)
        elif mapped == [0]:
            assert not memory and src["Dest"]["Reg"] == [{"GpReg": "R8"}, span]
            sources.append(data)
        else:
            assert mapped == [2]
            assert src["Dest"]["Reg"] == [{"GpReg": "R15"}, {"start_byte": 0, "end_byte": 1}]
            sources.append(controls)
    assert sorted(map(len, sources)) == [16, width]
    expr = output["computation"]
    assert expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"
    root = rotate_cl.evaluate(expr, sources, memory_index)

    # Control variables precede every data variable in the diagram.
    # Restricting them leaves a canonical function of every source bit.
    # Target parity starts even, toggling for each selected bit that can
    # reach the low destination byte. An out-of-range start never wraps.
    control_bits = {rotate_cl.nodes[v][0]: 1 << i for i, v in enumerate(controls)}
    for start in range(256):
        expected = 1
        for length in range(256):
            last = start + length - 1
            if 1 <= length <= 8 and last < width:
                expected = rotate_cl.xor(expected, data[last])
            control = start | length << 8
            value = root
            while value >= 2:
                bit, lo, hi = rotate_cl.nodes[value]
                if bit not in control_bits:
                    break
                value = hi if control & control_bits[bit] else lo
            assert value == expected, (raw.hex(), start, length)
    return 4


def result_parity(encoding, output, output_index):
    """Check all low-byte inputs of one Ryzen BMI synthesis row.

    Each expression is checked before interpreting it. R/M is the data
    source except for ANDN, which complements VEX.vvvv before AND. Only
    the low byte contributes to parity. No high bit can affect the low
    byte through AND, subtraction, addition or a low-byte mask count.
    """
    raw = bytes.fromhex(encoding["dataflows"]["addresses"]["instr"])
    memory = raw[4] < 0x40
    # Match the corresponding register shape for checking the expression.
    op = bytes([raw[3], raw[4] | 0xc0])
    assert raw[:3] in (b"\xc4\x02\x00", b"\xc4\x02\x80") and len(raw) == 5
    width = 64 if raw[2] else 32
    expr = output["computation"]
    assert expr["output_type"] == {"Integer": {"num_bits": 1}}
    holes = [{"Hole": n} for n in range(3)]
    x, y, z = holes
    # (expected operations, part supplying each hole, expected bit width)
    two = [(0, width), (2, 8 if op[0] == 0xf5 else width)]
    one = [(0, width)]
    ops, args = {
        b"\xf2\xc0": ([x, y, "Not", "And", "Parity"], two),
        b"\xf5\xc0": ([x, y, "BitMask", "And", "Parity"], two),
        b"\xf3\xc8": ([x, y, {"Const": 1}, "Sub", "And", "Parity"], one * 2),
        b"\xf3\xd0": ([x, "Parity", y, z, "Add", "Parity", "Xor", "Not"], one * 2 + [None]),
        b"\xf3\xd8": ([x, {"Crop": {"num_bits": 8}}, "IsZero"], one),
    }[op]
    assert expr["expr"]["ops"] == ops
    for arg, expected in zip(expr["arg_interpretation"], args, strict=True):
        if expected is None:
            assert expr["consts"][arg["Const"]] == 255
            continue
        part, bits = expected
        value = arg["Input"]
        assert value["num_bits"] == bits
        source = value["index"]
        if memory and part == 0:
            assert value["encoding"] == "SignedLittleEndian"
            assert output["inputs"]["inputs"][source] == {
                "Dest": {"Mem": [1, {"start_byte": 0, "end_byte": bits // 8 - 1}]}}
            continue
        assert value["encoding"] == ("UnsignedBigEndian" if bits == 8 else "SignedBigEndian")
        positions = [pos for pos, term in enumerate(encoding["bits"]) if term == {"Part": part}]
        assert positions == ([0, 1, 2, 29] if part == 0 else [19, 20, 21, 22])
        reg = output["inputs"]["inputs"][source]["Dest"]["Reg"]
        assert reg[1] == {"start_byte": 0, "end_byte": bits // 8 - 1}
        loc = {"InputForOutput": {"output_index": output_index, "input_index": source}}
        assert loc in encoding["parts"][part]["mapping"]["Register"]["locations"]

    def even(v):
        return 1 - ((v & 255).bit_count() & 1)

    for a in range(256):
        for b in range(256 if op[0] != 0xf3 else 1):
            if op[0] == 0xf2:
                pf, result = even(a & ~b), a & (255 ^ b)
            elif op[0] == 0xf5:
                pf, result = even(a & ((1 << b) - 1)), a if b >= 8 else a % (1 << b)
            elif op[1] == 0xc8:
                pf, result = even(a & (a - 1)), a - (a & -a)
            elif op[1] == 0xd0:
                pf, result = 1 ^ even(a) ^ even(a + 255), a ^ (a - 1)
            else:
                pf, result = int(a == 0), a & -a
            assert pf == even(result)
    return 4


def outputs(encoding, model):
    """Direct constants, unmodified flags and checked result expressions."""
    prior, set_bits, cleared, derived = STATUS, 0, 0, 0
    for index, output in enumerate(encoding["dataflows"]["outputs"]):
        if "Mem" in output["target"]:
            continue
        reg, span = output["target"]["Reg"]
        if reg.get("GpReg") != "RFlags":
            continue
        assert span["start_byte"] == span["end_byte"]
        flag = FLAGS[span["start_byte"]]
        prior &= ~flag
        computation = output["computation"]
        if computation:
            ops = computation["expr"]["ops"]
            if ops == [{"Const": 1}]:
                set_bits |= flag
            elif ops == [{"Const": 0}]:
                cleared |= flag
            elif (flag == 4 and model < 2 and
                  re.fullmatch("C402(?:00|80)F[235]..", encoding["dataflows"]["addresses"]["instr"])):
                derived = result_parity(encoding, output, index)
            elif (flag == 4 and model < 2 and
                  re.fullmatch("C402(?:00|80)F7..", encoding["dataflows"]["addresses"]["instr"])):
                derived = bextr_parity(encoding, output, index)
    return set_bits, cleared, prior, derived


def expression_bit(expr, x, carry, carry_first=False):
    """Evaluate the operations used by this archive's byte-rotate OF outputs.

    The libLISA stack holds 128-bit values. Python's unbounded temporary
    integers are equivalent here because every selection, parity computation
    and extraction uses only low bits, and there is no arithmetic right shift.
    """
    args = []
    for arg in expr["arg_interpretation"]:
        if "Const" in arg:
            args.append(expr["consts"][arg["Const"]])
            continue
        spec = arg["Input"]
        i = spec["index"]
        val, width = ((x, 8), (carry, 1))[i ^ carry_first]
        assert spec["num_bits"] == width
        assert spec["encoding"] in ("SignedBigEndian", "UnsignedBigEndian")
        if spec["encoding"] == "SignedBigEndian" and val >> (width - 1):
            val -= 1 << width
        args.append(val)
    stack = []
    for op in expr["expr"]["ops"]:
        if isinstance(op, dict):
            if "Const" in op:
                stack.append(op["Const"])
            elif "Hole" in op:
                stack.append(args[op["Hole"]])
            elif "Crop" in op:
                stack[-1] &= (1 << op["Crop"]["num_bits"]) - 1
            else:
                sel = op["Select"]
                stack[-1] = (stack[-1] >> sel["num_skip"]) & ((1 << sel["num_take"]) - 1)
        elif op == "Not":
            stack[-1] = ~stack[-1]
        elif op == "Parity":
            stack[-1] = 1 ^ ((stack[-1] & 255).bit_count() & 1)
        else:
            b = stack.pop()
            if op == "Add":
                stack[-1] += b
            elif op == "Shl":
                stack[-1] <<= b & 127
            elif op == "Or":
                stack[-1] |= b
            elif op == "And":
                stack[-1] &= b
            elif op == "ExtractBits":
                a = stack.pop()
                selected = (i for i in range(128) if (b >> i) & 1)
                stack.append(sum(((a >> bit) & 1) << j for j, bit in enumerate(selected)))
            else:
                raise ValueError(op)
    assert len(stack) == 1
    return stack[0] & 1


def rotate_terms(encoding):
    """Recover the input terms from unit vectors, then test every input."""
    flow = encoding["dataflows"]
    assert not flow["found_dependent_bytes"] and len(flow["addresses"]["memory"]) == 1
    fields, = encoding["parts"]
    part = fields["mapping"]["Register"]
    regs = "Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15".split()
    bits = encoding["bits"]
    rex = len(bits) == 32
    assert [i for i, b in enumerate(bits) if b == {"Part": 0}] == ([8, 9, 10, 24] if rex else [8, 9])
    assert [r["GpReg"] for r in part["mapping"]] == (regs if rex else regs[:4])
    byte = int(not rex and bits[10] == {"Fixed": 1})
    targets = [(idx, out) for idx, out in enumerate(flow["outputs"])
               if out["target"]["Reg"] == [{"GpReg": "RFlags"}, {"start_byte": 5, "end_byte": 5}]]
    if not targets:
        # Unmodified flag. An output with a missing computation would fail below.
        return 0
    (idx, output), = targets
    assert {"InputForOutput": {"output_index": idx, "input_index": 0}} in part["locations"]
    args = output["inputs"]["inputs"]
    assert len(args) in (1, 2)
    for arg, (reg, pos) in zip(args, [("Rax", byte), ("RFlags", 0)]):
        assert arg["Dest"]["Reg"] == [{"GpReg": reg}, {"start_byte": pos, "end_byte": pos}]
    expr = output["computation"]
    assert expr and expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"
    assert all(a["Input"]["index"] < len(args) for a in expr["arg_interpretation"] if "Input" in a)
    return byte_mask(expr)


def byte_mask(expr, carry_first=False):
    truth = [expression_bit(expr, x & 255, x >> 8, carry_first) for x in range(512)]
    mask = sum(1 << bit for bit in range(9) if truth[1 << bit])
    assert mask.bit_count() == 2
    assert all(value == ((x & mask).bit_count() & 1) for x, value in enumerate(truth))
    return mask


def compare_rotates(model, entries):
    """Emit the actual prior-OF or input-bit dependency, separate from constants."""
    used = {}
    count = 0
    for rex, rm in byte_registers():
        for group in range(4):
            for imm in range(256):
                n = imm & 31
                if n < 2 or (group >= 2 and n % 9 == 0):
                    continue
                raw = rex + bytes([0xc0, 0xc0 + group * 8 + rm, imm])
                value = int.from_bytes(raw, "big")
                matches = set()
                for mask, patterns in entries[len(raw)].items():
                    for index, row in patterns.get(value & mask, ()):
                        if index not in used:
                            used[index] = rotate_terms(row)
                        matches.add(used[index])
                if len(matches) != 1:
                    raise ValueError((model, raw.hex(), matches))
                # Model 5..9 marks the rotate observation in the test stream.
                sys.stdout.buffer.write(ROW.pack(5 + model, len(raw), matches.pop(), 0, 0, 0) + raw)
                count += 1
    assert count == 18240
    assert len(used) == (216 if model < 3 else 222)
    assert sum(x == 0 for x in used.values()) == (0 if model < 3 else 60)
    print(FILES[model][0], len(used), "rotate rows,", count, "encodings", file=sys.stderr)


# Symbolic 128-bit stack for the C1 computations in this archive. Represent
# each bit in algebraic normal form. A monomial is a mask of input bits,
# the empty product (mask 0) is one, and XOR is symmetric difference.
ZERO, ONE = frozenset(), frozenset([0])


def product(x, y):
    result = set()
    for a in x:
        for b in y:
            result.symmetric_difference_update([a | b])
    return frozenset(result)


def literal(n, size=128):
    return [ONE if n >> bit & 1 else ZERO for bit in range(size)]


def concrete(bits):
    assert all(bit in (ZERO, ONE) for bit in bits)
    return sum(1 << i for i, bit in enumerate(bits) if bit)


def wide_expression(expr, sources, memory_index=None, *, shift=False):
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
        # libLISA treats a numeric register as big-endian and a byte
        # slice as little-endian. Reverse bytes only for the other encoding.
        if fmt.endswith("LittleEndian") != (spec["index"] == memory_index):
            # Shift observations can read only a prefix or suffix, even
            # 3, 5, 6 or 7 bytes. Reverse bytes and preserve bits in each.
            assert len(x) % 8 == 0
            x = [x[j + k] for j in range(len(x) - 8, -1, -8) for k in range(8)]
        pad = x[-1] if fmt.startswith("Signed") else ZERO
        args.append(x + [pad] * (128 - len(x)))
    stack = []
    for op in expr["expr"]["ops"]:
        if isinstance(op, dict):
            if "Const" in op:
                stack.append(literal(op["Const"]))
            elif "Hole" in op:
                stack.append(args[op["Hole"]])
            elif "Rol" in op:
                size = op["Rol"]["num_bits"]
                n = (concrete(stack.pop()) & 0xffffffff) % size
                a = stack.pop()[:size]
                stack.append(a[-n:] + a[:-n] + [ZERO] * (128 - size))
            else:
                start = 0 if "Crop" in op else op["Select"]["num_skip"]
                size = op["Crop"]["num_bits"] if "Crop" in op else op["Select"]["num_take"]
                stack.append(stack.pop()[start:start + size] + [ZERO] * (128 - size))
        elif op == "Not":
            stack.append([x ^ ONE for x in stack.pop()])
        elif op == "IsZero":
            stack.append(literal(int(concrete(stack.pop()) == 0)))
        elif op == "Parity":
            even = ONE
            for b in stack.pop()[:8]:
                even ^= b
            stack.append([even] + [ZERO] * 127)
        else:
            b, a = stack.pop(), stack.pop()
            if op == "Sub":
                stack.append(literal(concrete(a) - concrete(b)))
            elif op == "Add":
                z, carry = [], ZERO
                for x, y in zip(a, b):
                    z.append(x ^ y ^ carry)
                    carry = product(x, y) ^ product(x ^ y, carry)
                stack.append(z)
            elif op == "Shl":
                # Some memory rows shift a constant by a symbolic value.
                # Select between shifted and original at each of seven stages.
                for k, bit in enumerate(b[:7]):
                    if bit:
                        n = 1 << k
                        z = [ZERO] * n + a[:128 - n]
                        a = z if bit == ONE else [x ^ product(x ^ y, bit) for x, y in zip(a, z)]
                stack.append(a)
            elif op == "Shr":
                n = concrete(b) & 127
                stack.append(a[n:] + [a[-1]] * n)
            elif op == "Xor":
                stack.append([x ^ y for x, y in zip(a, b)])
            elif op == "ExtractBits":
                mask = concrete(b)
                selected = [x for i, x in enumerate(a) if (mask >> i) & 1]
                stack.append(selected + [ZERO] * (128 - len(selected)))
            elif op == "Or":
                stack.append([x ^ y ^ product(x, y) for x, y in zip(a, b)])
            elif op == "And":
                stack.append([product(x, y) for x, y in zip(a, b)])
            else:
                raise ValueError(op)
    result, = stack
    # Only linear terms. Rotates need exactly two distinct bits.
    # Shifts can reduce to one bit or zero. Position 65 denotes CF.
    terms = result[0]
    assert len(terms) in ((0, 1, 2) if shift else (2,))
    assert all(t.bit_count() == 1 for t in terms)
    return tuple(sorted(t.bit_length() for t in terms))


def wide_terms(encoding, width, count):
    flow = encoding["dataflows"]
    assert not flow["found_dependent_bytes"] and len(flow["addresses"]["memory"]) == 1
    fields = encoding["parts"]
    part = fields[-1]["mapping"]["Register"]
    regs = "Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15".split()
    bits = encoding["bits"]
    rex = len(bits) == 32
    assert [i for i, b in enumerate(bits) if b == {"Part": len(fields) - 1}] == (
        [8, 9, 10, 24] if rex else [8, 9, 10])
    assert [r["GpReg"] for r in part["mapping"]] == (regs if rex else regs[:8])
    imm_bits = width.bit_length() - 1
    if len(fields) == 2:
        assert fields[0]["mapping"]["Imm"]["bits"] is None
        assert [i for i, b in enumerate(bits) if b == {"Part": 0}] == list(range(imm_bits))
    else:
        assert len(fields) == 1 and count == 2
    targets = [(idx, out) for idx, out in enumerate(flow["outputs"])
               if out["target"]["Reg"] == [{"GpReg": "RFlags"}, {"start_byte": 5, "end_byte": 5}]]
    if not targets:
        return (0, 0)
    (idx, output), = targets
    assert {"InputForOutput": {"output_index": idx, "input_index": 0}} in part["locations"]
    args = output["inputs"]["inputs"]
    assert len(args) in (1, 2)
    assert args[0]["Dest"]["Reg"] == [{"GpReg": "Rax"}, {"start_byte": 0, "end_byte": width // 8 - 1}]
    sources = [[frozenset([1 << i]) for i in range(width)]]
    if len(args) == 2:
        if args[1] == {"Imm": 0}:
            assert len(fields) == 2
            assert {"InputForOutput": {"output_index": idx, "input_index": 1}} in (
                fields[0]["mapping"]["Imm"]["locations"])
            sources.append(literal(count, imm_bits))
        else:
            assert args[1]["Dest"]["Reg"] == [{"GpReg": "RFlags"}, {"start_byte": 0, "end_byte": 0}]
            sources.append([frozenset([1 << 64])])
    expr = output["computation"]
    assert expr and expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"
    return wide_expression(expr, sources)


def memory_terms(encoding, width, count):
    """Prove the direct address and dependencies of the archived OF output."""
    flow = encoding["dataflows"]
    assert not flow["found_dependent_bytes"] and memory_size(encoding) == width // 8
    fields = encoding["parts"]
    bits = encoding["bits"]
    positions = [8, 9, 10, 24] if len(bits) == 32 else [8, 9, 10]
    check_base(encoding, flow["addresses"]["memory"][1], len(fields) - 1, positions)
    imm_bits = width.bit_length() - 1
    if len(fields) == 2:
        assert width != 8 and fields[0]["mapping"]["Imm"]["bits"] is None
        assert [i for i, b in enumerate(bits) if b == {"Part": 0}] == list(range(imm_bits))
    else:
        assert len(fields) == 1 and (width == 8 or count == 2)
    (idx, output), = [(k, out) for k, out in enumerate(flow["outputs"])
                      if out["target"].get("Reg") == [
                          {"GpReg": "RFlags"}, {"start_byte": 5, "end_byte": 5}]]
    args = output["inputs"]["inputs"]
    mem = {"Dest": {"Mem": [1, {"start_byte": 0, "end_byte": width // 8 - 1}]}}
    cf = {"Dest": {"Reg": [{"GpReg": "RFlags"}, {"start_byte": 0, "end_byte": 0}]}}
    expr = output["computation"]
    assert expr and expr["output_type"] == {"Integer": {"num_bits": 1}}
    assert expr["output_encoding"] == "UnsignedBigEndian"
    if width == 8:
        assert args in ([mem], [cf, mem])
        assert all(a["Input"]["index"] < len(args) for a in expr["arg_interpretation"] if "Input" in a)
        mask = byte_mask(expr, carry_first=len(args) == 2)
        return tuple(j + 1 if j < 8 else 65 for j in range(9) if mask >> j & 1)

    sources = [[frozenset([1 << i]) for i in range(width)]]
    if args == [cf, mem]:
        sources.insert(0, [frozenset([1 << 64])])
    elif args == [mem, {"Imm": 0}]:
        assert len(fields) == 2
        assert {"InputForOutput": {"output_index": idx, "input_index": 1}} in (
            fields[0]["mapping"]["Imm"]["locations"])
        sources.append(literal(count, imm_bits))
    else:
        assert args == [mem]
    return wide_expression(expr, sources, memory_index=args.index(mem))


def compare_modrm_rotates(model, entries, memory=False):
    """Wide register forms and direct memory forms use one-based bit positions."""
    used = {}
    count = 0
    recover = memory_terms if memory else wide_terms
    widths = (8, 32, 64) if memory else (32, 64)
    for width in widths:
        for reg in range(16):
            if memory and reg % 8 in (4, 5):
                continue
            prefix = 0x40 | (8 if width == 64 else 0) | (reg >> 3)
            rex = b"" if prefix == 0x40 else bytes([prefix])
            for group in range(4):
                for imm in range(256):
                    n = imm & (63 if width == 64 else 31)
                    if n < 2 or (width == 8 and group >= 2 and n % 9 == 0):
                        continue
                    modrm = (0 if memory else 0xc0) + group * 8 + reg % 8
                    raw = rex + bytes([0xc0 if width == 8 else 0xc1, modrm, imm])
                    value = int.from_bytes(raw, "big")
                    matches = set()
                    for mask, patterns in entries[len(raw)].items():
                        for index, row, checks in patterns.get(value & mask, ()):
                            if any(not valid[sum(((value >> bit) & 1) << j for j, bit in enumerate(pos))]
                                   for pos, valid in checks):
                                continue
                            cache = used.setdefault(index, {})
                            key = (width, n) if width != 8 else (8, 0)
                            if key not in cache:
                                cache[key] = recover(row, width, n)
                            matches.add(cache[key])
                    if len(matches) != 1:
                        raise ValueError((model, raw.hex(), matches))
                    a, b = matches.pop()
                    sys.stdout.buffer.write(ROW.pack(10 + model, len(raw), a, b, width, memory) + raw)
                    count += 1
    if memory:
        assert count == 34368
        assert len(used) == (159 if model < 3 else 156)
        assert sum(len(v) for v in used.values()) == 632
        print(FILES[model][0], len(used), "memory rotate rows,", count, "encodings", file=sys.stderr)
        return
    assert count == 31232
    assert len(used) == (15 if model < 3 else 12)
    assert sum(set(v.values()) == {(0, 0)} for v in used.values()) == (0 if model < 3 else 6)
    print(FILES[model][0], len(used), "wide rotate rows,", count, "encodings", file=sys.stderr)


def compare(model, stream):
    name, size, expected = FILES[model]
    rows, rotates, wide, variable, memory_rotates = {}, {}, {}, {}, {}
    aux, memory_shifts, double, memory_cl = {}, {}, {}, {}
    shift_rows = {}
    double_imm, proofs = {}, {}
    cl_shifts = ({}, {})
    displaced = {}
    for index, encoding in encodings(stream, size, expected, displaced):
        bits = len(encoding["bits"])
        if bits > 48:
            continue
        mask, value, checks = constraints(encoding)
        instr = encoding["dataflows"]["addresses"]["instr"]
        if re.fullmatch(r"(?:4.)?0FA[4C]....", instr):
            double_imm[index] = encoding
        if re.fullmatch(r"(?:4.)?C[01][EF23]...", instr):
            key = bits // 8, memory_size(encoding)
            shift_rows.setdefault(key, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
        if re.fullmatch(r"(?:4.)?D[23][23EF].", instr):
            memory = int(instr[-2], 16) < 4
            cl_shifts[memory].setdefault(bits // 8, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
        if auxiliary.DOUBLE.fullmatch(instr):
            key = bits // 8, memory_size(encoding)
            double.setdefault(key, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
            continue
        if auxiliary.MEMORY.fullmatch(instr):
            key = bits // 8, memory_size(encoding)
            memory_shifts.setdefault(key, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
            continue
        if auxiliary.FORMS.fullmatch(instr):
            aux.setdefault(bits // 8, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
            continue
        if re.fullmatch(r"(?:4.)?D[23][01].", instr):
            assert len(encoding["parts"]) == 1
            base_bits = [0, 1, 2, 16] if bits == 24 else [0, 1, 2]
            check_base(encoding, encoding["dataflows"]["addresses"]["memory"][1], 0, base_bits)
            memory_cl.setdefault(bits // 8, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
            continue
        if re.fullmatch(r"(?:4.)?D[23][CD].", instr):
            variable.setdefault(bits // 8, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
            continue
        if re.fullmatch(r"(?:4.)?C[01][01]...", instr):
            memory_rotates.setdefault(bits // 8, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
            continue
        if re.fullmatch(r"(?:4.)?C0[CD]...", encoding["dataflows"]["addresses"]["instr"]):
            assert not checks
            rotates.setdefault(bits // 8, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding)
            )
        if re.fullmatch(r"(?:4.)?C1[CD]...", encoding["dataflows"]["addresses"]["instr"]):
            wide.setdefault(bits // 8, {}).setdefault(mask, {}).setdefault(value, []).append(
                (index, encoding, checks)
            )
        rows.setdefault((bits // 8, mask), {}).setdefault(value, []).append(
            (index, checks, outputs(encoding, model), memory_size(encoding))
        )
    cleared_cf = shift_overflow.compare(model, shift_rows, ROW, check_base, wide_expression, literal)
    shift_overflow.compare_variable(model, cl_shifts, ROW, check_base)
    auxiliary.compare_double(model, double, ROW, check_base)
    double_displacement.compare(model, displaced, constraints, ROW)
    auxiliary.compare(model, aux, ROW)
    auxiliary.compare_memory(model, memory_shifts, ROW, outputs, cleared_cf)
    compare_rotates(model, rotates)
    compare_modrm_rotates(model, wide)
    compare_modrm_rotates(model, memory_rotates, memory=True)
    rotate_cl.compare(model, variable, ROW)
    rotate_cl.compare(model, memory_cl, ROW, memory=True)
    by_size = {}
    for (n, mask), entries in rows.items():
        by_size.setdefault(n, []).append((mask, entries))
    count, gaps, used = 0, 0, set()
    of_gaps = [0, 0]
    for raw, flags, width in chain(((data, f, 0) for data, f in candidates(model)), additional(model)):
        value = int.from_bytes(raw, "big")
        result = None
        width_match = False
        incomplete = False
        double_rows = []
        for mask, entries in by_size[len(raw)]:
            for index, checks, out, actual_width in entries.get(value & mask, ()):
                if any(not valid[sum(((value >> bit) & 1) << j for j, bit in enumerate(pos))]
                       for pos, valid in checks):
                    continue
                if index in double_imm and actual_width == width:
                    double_rows.append(index)
                if not flags:
                    # The 7700X OR has no matching clean row. For SHRD the
                    # broad row omits the AF computation even where narrower
                    # rows also match. Reject the entire affected range.
                    if actual_width == width:
                        if model == 1:
                            raise ValueError((name, raw.hex(), "unexpected OR row", index))
                        if index == {0: 20685, 4: 94508}[model] and not any(b & 16 for b in out):
                            incomplete = True
                    continue
                evidence = tuple(bits & flags for bits in out)
                if sum(evidence) != flags or result not in (None, evidence):
                    raise ValueError((name, raw.hex(), index, result, evidence))
                result = evidence
                if actual_width == width:
                    width_match = True
                    used.add(index)
        terms = double_shift.compare(double_imm, double_rows, proofs, raw, check_base) if double_rows else None
        if terms == 0:
            # Distinguish no complete OF computation from a narrower
            # computation shadowed by a missing broad-row result.
            answers = [proofs[idx, raw[-1] % 64, False] for idx in double_rows]
            assert raw[-3] == 0xac and raw[-2] < 64 and raw[-1] % 64 > 48
            assert len(answers) in (1, 2) and answers.count(0) == 1
            of_gaps[len(answers) - 1] += 1
        if not flags:
            if model != 1 and not incomplete:
                raise ValueError((name, raw.hex(), "missing incomplete SHRD row"))
            assert terms == (None if model == 1 else 0)
            tag = model if terms is None else 45 + model
            sys.stdout.buffer.write(ROW.pack(tag, len(raw), 0, 0, 0, 0) + raw)
            gaps += 1
            continue
        if not width_match:
            raise ValueError((name, raw.hex(), "uncovered", width, result))
        if raw in cleared_cf:
            # Merge the separate variable-immediate proof into the
            # constant-only projection used by the register checker.
            yes, no, kept, derived = result
            result = yes, no | 1, kept, derived
        tag = model
        if terms is not None:
            # Tags 45..49 retain AF and pack the independent pair of OF
            # terms in the final word, or zero for missing OF evidence.
            assert result[3] == 0
            result = (*result[:3], terms)
            tag += 45
        sys.stdout.buffer.write(ROW.pack(tag, len(raw), *result) + raw)
        count += 1
    assert of_gaps == ([10496, 1024] if model in (0, 1, 4) else [0, 0])
    assert len({k[0] for k in proofs}) == (482, 494, 489, 489, 491)[model]
    assert len(used) == (2038, 2040, 2038, 1971, 1969)[model]
    print(name, len(used), "rows,", count, "encodings,", gaps, "evidence gaps", file=sys.stderr)


def main():
    archive = Path(os.environ["LIBLISA_ARCHIVE"]).resolve()
    with archive.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if digest != DIGEST:
        raise ValueError(f"wrong archive SHA-256: {digest}")
    reader = os.environ.get("LIBLISA_7Z", "7z")
    with subprocess.Popen([reader, "e", "-so", str(archive)], stdout=subprocess.PIPE) as process:
        for model in range(len(FILES)):
            compare(model, process.stdout)
        if process.stdout.read(1) or process.wait():
            raise ValueError("unexpected libLISA 7z output")


if __name__ == "__main__":
    main()
