"""Audit double shifts with a signed disp8 or disp32 in the libLISA models."""
import sys
import auxiliary
import double_shift


def length(raw):
    """Minimum REX, SHLD/SHRD and ModRM 01 or 10 without a SIB."""
    j = 2 + int(0x40 <= raw[0] <= 0x4f)
    if raw[j-2:j] not in (b"\x0f\xa4", b"\x0f\xac", b"\x0f\xa5", b"\x0f\xad"):
        return None
    if raw[j] & 7 == 4 or raw[j] >> 6 not in (1, 2):
        return None
    return 1 if raw[j] >> 6 == 1 else 4


def project(row):
    """Prove the displacement selects only the signed address addend.

    Remove that independent part and its bits so the existing AF/OF
    evaluators can use the same positions as a no-displacement row.
    The returned key uses the r/m field as an index, including RBP/R13.
    """
    flow = row["dataflows"]
    assert not flow["found_dependent_bytes"]
    raw = bytes.fromhex(flow["addresses"]["instr"])
    n = length(raw)
    j = 2 + int(0x40 <= raw[0] <= 0x4f)
    immediate = int(raw[j-1] in (0xa4, 0xac))
    assert n in (1, 4) and len(raw) == j + 1 + n + immediate
    loc = {"MemoryAddress": {"memory_index": 1, "input_index": 1}}
    d, = [idx for idx, part in enumerate(row["parts"])
          if part["mapping"].get("Imm", {}).get("locations") == [loc]]
    # The bit positions count backwards by byte, with low-order bits first.
    signed = [{"Negative" if bit == 8*n - 1 else "Positive": bit}
              for byte in reversed(range(n)) for bit in range(8*byte, 8*byte+8)]
    assert row["parts"][d]["mapping"] == {"Imm": {
        "mapping": {"BitOrder": signed}, "bits": None, "locations": [loc]}}
    start = immediate * 8
    stop = start + n * 8
    bits = row["bits"]
    assert len(bits) == 8 * len(raw)
    assert [b for b, field in enumerate(bits) if field == {"Part": d}] == list(range(start, stop))
    assert bits[stop+6:stop+8] == [{"Fixed": int(n == 1)}, {"Fixed": int(n == 4)}]
    assert all(op.get("Imm", -1) < d for out in flow["outputs"] for op in out["inputs"]["inputs"])
    assert len(flow["addresses"]["memory"]) == 2
    data = flow["addresses"]["memory"][1]
    assert data["kind"] == "InputOutput" and data["alignment"] == 1
    base, disp = data["inputs"]["inputs"]
    assert disp == {"Imm": d}
    width = 64 if j == 3 and raw[0] & 8 else 32
    if immediate and bits[:5] == [{"Fixed": 0}] * 5 and (data["size"]["start"] == 4 or bits[5] == {"Fixed": 0}):
        return None  # only masked-zero counts
    assert data["size"] == {"start": width//8, "end": width//8}
    assert data["calculation"]["offset"] == 0
    for term_index, term in enumerate(data["calculation"]["terms"]):
        assert term == {"primary": {"shift": {"right": 0, "mult": int(term_index < 2)},
                                    "size": "U64"}, "second_use": None}

    # Keep flag expressions, dataflow inputs and field domains exactly intact.
    parts = row["parts"][:d] + row["parts"][d+1:]
    bits = bits[:start] + bits[stop:]
    bits[start+6:start+8] = [{"Fixed": 0}, {"Fixed": 0}]
    bits = [{"Part": field["Part"]-1} if isinstance(field, dict) and field.get("Part", -1) > d
            else field for field in bits]
    key = raw[:j] + bytes([raw[j] & 63]) + raw[j+1+n:]
    terms = list(data["calculation"]["terms"])
    terms[1] = terms[2]
    base_only = dict(data, inputs={"inputs": [base]}, calculation=dict(data["calculation"], terms=terms))
    addresses = dict(flow["addresses"], instr=key.hex().upper(), memory=[flow["addresses"]["memory"][0], base_only])
    return n, width, dict(row, parts=parts, bits=bits, dataflows=dict(flow, addresses=addresses))


def check_base(row, data, index, positions, invert=0):
    """The displacement leaves r/m 5 available for RBP and R13."""
    mapping = row["parts"][index]["mapping"]["Register"]
    assert mapping["locations"] == [{"MemoryAddress": {"memory_index": 1, "input_index": 0}}]
    assert [k for k, field in enumerate(row["bits"]) if field == {"Part": index}] == positions
    assert mapping["mapping"] == [
        None if ((k ^ invert) & 7) == 4 else {"GpReg": double_shift.NAMES[k ^ invert]}
        for k in range(1 << len(positions))]
    assert data["inputs"]["inputs"][0] == {
        "Dest": {"Reg": [{"GpReg": double_shift.NAMES[invert]}, {"start_byte": 0, "end_byte": 7}]}}


def immediate_af(row):
    af, = [out for out in row["dataflows"]["outputs"] if out["target"].get("Reg") == [
        {"GpReg": "RFlags"}, {"start_byte": 2, "end_byte": 2}]]
    expr = af["computation"]
    if expr is None:
        return None
    assert expr["output_type"] == {"Integer": {"num_bits": 1}}
    ops = expr["expr"]["ops"]
    assert ops in ([{"Const": 0}], [{"Const": 1}])
    return ops[0]["Const"]


def compare(model, encodings, constraints, record):
    rows, entries, cl_af, cl_of, afs, terms = {}, {1: {}, 4: {}}, {}, {}, {}, {}
    classified = missing = complete_cl = 0
    for index, row in encodings.items():
        projected = project(row)
        if projected is None:
            continue
        n, width, row = projected
        rows[index] = row
        key = bytes.fromhex(row["dataflows"]["addresses"]["instr"])
        mask, value, checks = constraints(row)
        if key[-3] != 15:
            used_bits = 6 if width == 64 else 5
            assert row["bits"][used_bits:8] == ["DontCare"] * (8 - used_bits)
        entries[n].setdefault((len(key), width//8), {}).setdefault(mask, {}).setdefault(
            value, []).append((index, row, checks))
    used = set()
    for n in (1, 4):
        for width in (32, 64):
            for dst in range(16):
                if dst & 7 == 4:
                    continue
                for src in range(16):
                    rex = 0x40 | (width == 64) << 3 | (src >> 3) << 2 | dst >> 3
                    prefix = b"" if rex == 0x40 else bytes([rex])
                    modrm = (src & 7) << 3 | (dst & 7)
                    disp = (-7 if n == 1 else 0x12345678).to_bytes(n, "little", signed=True)
                    for op in (0xa5, 0xad, 0xa4, 0xac):
                        for count in range(1, 2 if op & 1 else width):
                            tail = b"" if op & 1 else bytes([count])
                            key = prefix + bytes([15, op, modrm]) + tail
                            matches = list(auxiliary.matching(entries[n], key, width))
                            assert matches, (model, n, key.hex())
                            results, overflow = set(), set()
                            for index, row in matches:
                                used.add(index)
                                if op & 1:
                                    if index not in cl_af:
                                        cl_af[index] = auxiliary.double_af(row, width)
                                    results.add(cl_af[index])
                                    shape = width, True, False, src == 1, False
                                    if (index, shape) not in cl_of:
                                        cl_of[index, shape] = double_shift.cl_overflow(
                                            row, *shape, check_base)
                                    overflow.add(cl_of[index, shape])
                                else:
                                    if index not in afs:
                                        afs[index] = immediate_af(row)
                                    results.add(afs[index])
                                    if count > 1:
                                        k = index, count
                                        if k not in terms:
                                            terms[k] = double_shift.positions(row, count, False, check_base)
                                        overflow.add(terms[k])
                            assert not {0, 1} <= results
                            assert len(overflow - {0}) <= 1
                            af = None if None in results else results.pop()
                            of = 0 if not overflow or 0 in overflow else overflow.pop()
                            assert (af is None) == (of == 0) or not op & 1 and count == 1
                            if op & 1:
                                complete_cl += int(af is not None)
                            elif af is not None:
                                classified += 1
                            else:
                                missing += 1
                            raw = prefix + bytes([15, op, modrm | (0x40 if n == 1 else 0x80)]) + disp + tail
                            sys.stdout.buffer.write(record.pack(
                                50+model+5*(op & 1), len(raw), 16*int(af == 1), 16*int(af == 0), 0, of) + raw)
    assert len(used) == len(rows) == (526, 534, 510, 510, 531)[model]
    assert len(encodings) == len(rows) + 6  # zero-count SHLD rows
    assert len(cl_af) == 24 and len(afs) == len(rows) - 24
    assert classified + missing == 84224
    print("SHLD/SHRD displaced", model, len(rows), "rows,", classified, "immediate AF,",
          missing, "gaps,", complete_cl, "CL forms", file=sys.stderr)
