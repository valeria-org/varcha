"""Static APX memory layout comparison for check_xed_inventory.py."""
from collections import Counter
import re

import varcha as v


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def with_address(b, eip):
    # Both 66 and 67 precede REX2. Keep the writer's prefix order.
    at = int(b[0] == 0x66)
    return b[:at] + b"\x67" * eip + b[at:]


def evex_examples(table, found):
    omitted, selected = Counter(), {}
    for (mode, number, h), (_, text) in found.items():
        row = table[number]
        if mode != 64 or not row.isa_set.startswith("APX_") or "[" not in text:
            continue
        if row.category == "AMX_TILE" or row.iclass in ("ENQCMD", "ENQCMDS", "MOVDIR64B"):
            omitted[row.iclass] += 1
            continue
        b = bytearray.fromhex(h.removeprefix("67"))
        require(b[0] == 0x62, h)
        # Clear B4 and inverted X3, B3, X4 extensions for no base or index.
        b[1] = (b[1] | 0x60) & 0xf7
        b[2] |= 4
        rm, mod = b[5] & 7, b[5] >> 6
        require(mod != 3, h)
        sib = rm == 4
        disp_only = rm == 5 or (sib and b[6] & 7 == 5)
        tail = 6 + int(sib) + (4 if disp_only else 0, 1, 4)[mod]
        b[5] = (b[5] & 56) | 5
        raw = bytes(b[:6] + bytes(4) + b[tail:])
        before = (number, row.iform, re.sub(r"\[.*?\]", "[rip]", text))
        require(selected.setdefault(raw, before) == before, ("source disagreement", h, raw.hex()))
    require(len(selected) == 2083 and sum(omitted.values()) == 13, (len(selected), omitted))
    require(len({n for n, _, _ in selected.values()}) == 1242, "wrong APX pattern count")
    require(len({f for _, f, _ in selected.values()}) == 692, "wrong APX IFORM count")
    for raw, source in selected.items():
        yield raw, 6, source


def rex2_examples():
    # Extended ModRM.reg selects r16, r23, r24 or r31. Vary W and 66
    # independently of the address size. Include trailing imm8/16/32.
    primary = (1, 3, 9, 11, 0x21, 0x23, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b,
               0x69, 0x6b, 0x85, 0x87, 0x89, 0x8b, 0x8d)
    secondary = (0x4c, 0xa4, 0xac, 0xaf, 0xb1, 0xb6, 0xb7, 0xbc, 0xbd, 0xbe, 0xbf, 0xc1)
    for m, ops in ((0, primary), (0x80, secondary)):
        for op in ops:
            for w in (16, 32, 64):
                if w == 16 and op in (0xb7, 0xbf):
                    continue
                count = (2 if w == 16 else 4) if op == 0x69 else int(op in (0x6b, 0xa4, 0xac))
                for high in (0x40, 0x44):
                    for reg in (0, 7):
                        payload = m | high | 8 * (w == 64)
                        head = b"\x66" * (w == 16) + bytes((0xd5, payload, op, (reg << 3) | 5))
                        yield head + bytes(4) + b"\x42" * count, len(head), None


def check(table, found, oracle):
    """Use XED to identify all transformed inputs and inspect all successful outputs."""
    inputs = [*evex_examples(table, found), *rex2_examples()]
    sources = oracle({with_address(raw, a).hex() for raw, _, _ in inputs for a in (0, 1)})
    require(len(sources) == 4894, len(sources))
    p = v.Profile.default(v.Target.X86)
    counts, differences, outputs = Counter(), Counter(), {}
    base = 1 << 52
    for raw, field, original in inputs:
        rip = sources[raw.hex()]
        if original is not None:
            require(original == rip, (original, rip))
        number, form, text = rip
        require("[rip]" in text, text)
        end = base + len(raw)
        for eip in (0, 1):
            data = with_address(raw, eip)
            h = data.hex()
            expected = text.replace("[rip]", "[eip]") if eip else text
            require(sources[h] == (number, form, expected), (h, sources[h], expected))
            item = v.decode(p, data, 0x1000)
            require(item.available and item.replay() == data, (h, item))
            arg, = (i for i, op in enumerate(item.operands) if isinstance(op.value, v.Memory))
            label = v.Label()
            block = v.Block(base, [v.Reference(item, arg, label)])
            for target in (end - (1 << 31), end + (1 << 31) - 1, end - (1 << 31) - 1,
                           end + (1 << 31), 0, (1 << 32) - 1, 1 << 32):
                fits = -(1 << 31) <= target - end < (1 << 31)
                fail = not fits and target >= 1 << 32
                try:
                    moved = v.assemble([block], branches=v.BranchPolicy.RELAX, symbols={label: target})
                except v.VarchaError as error:
                    require(fail and error.status == v.Status.RANGE, (h, target, error))
                    counts["range"] += 1
                    continue
                require(not fail, ("truncated", h, target, moved))
                promoted = int(not fits)
                prefix = "eip" if promoted else "rip"
                counts[prefix] += 1
                pos = field + promoted
                value = (target - end - promoted) & 0xffffffff
                expected = with_address(raw[:field] + value.to_bytes(4, "little") + raw[field+4:], promoted)
                result = moved.data
                if result != expected:
                    # W=1 ignores a redundant 66 on some forms. INV* canonicalizes W.
                    j = 2 + promoted
                    mask = result[j] ^ expected[j]
                    require(raw[0] == 0x62 and result[:j] == expected[:j]
                            and result[j+1:] == expected[j+1:] and
                            ((mask == 1 and expected[j] & 0x81 == 0x81)
                             or (mask == 128 and form.startswith(("INVEPT_", "INVVPID_", "INVPCID_")))),
                            (h, expected.hex(), result.hex()))
                    differences[mask] += 1
                fix, = moved.fixups
                require((fix.kind, fix.offset, fix.length, fix.address_bits, fix.target, fix.label) ==
                        (v.FieldKind.RELATIVE, pos, 4, 32 if promoted else 64, target, label), (h, fix))
                signed = value if value < 1 << 31 else value - (1 << 32)
                expr = prefix + (f"{signed:+#x}" if signed else "")
                description = (form, text.replace("[rip]", f"[{expr}]"))
                require(outputs.setdefault(result.hex(), description) == description, description)
    decoded = oracle(outputs)
    for h, description in outputs.items():
        require(h in decoded and decoded[h][1:] == description, (h, description, decoded.get(h)))
    require(counts == {"range": 14682, "rip": 9788, "eip": 9788}, counts)
    require(differences == {1: 3320, 128: 24} and len(outputs) == 8128, (differences, len(outputs)))
    print("APX layout", counts, differences, "distinct outputs", len(outputs))
