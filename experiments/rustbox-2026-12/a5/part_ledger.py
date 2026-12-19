# ------------------------------------------------------------- comparison

class Ledger:
    def __init__(self):
        self.agree = Counter()
        self.reviewed = Counter()
        self.open = []
        self.examples = {}
        self.lines = []

    def same(self, field, ref):
        self.agree[(field, ref)] += 1

    def differ(self, row, field, ref, ours, theirs, reason):
        key = (field, ref, reason or "OPEN")
        self.reviewed[key] += 1
        self.examples.setdefault(key, (row, ours, theirs))
        self.lines.append((row.key, field, ref, reason or "OPEN", row.raw.hex(), row.text,
                           str(ours), str(theirs)))
        if not reason:
            self.open.append(key)


def classify_bytes(row, ref, theirs, other):
    """Reason for a reference encoding that differs from Varcha's bytes.
    `other` is the reference's decoding of its own bytes."""
    raw, mode = row.raw, row.mode
    reasons = []
    ours = raw
    if row.encoding == "Rex2":
        ours = rex2_legacy(raw, mode)
        reasons.append("rex2-identity")
        if ours == theirs:
            return "+".join(reasons)
    a, b = layout(ours, mode), layout(theirs, mode)
    if ours[:a.opcode_at] == theirs[:b.opcode_at] or row.encoding == "Rex2":
        op_a, op_b = ours[a.opcode_at], theirs[b.opcode_at]
        rest_a, rest_b = ours[a.opcode_at + 1:], theirs[b.opcode_at + 1:]
        if op_a ^ op_b == 2 and op_a & 0xC4 == 0 and len(rest_a) == len(rest_b):
            reasons.append("direction")
            return "+".join(reasons)
        if op_a in (0xC0, 0xC1) and op_b in (0xD0, 0xD1) and rest_a[-1:] == b"\x01":
            reasons.append("count-one")
            if (rest_a[0] ^ rest_b[0]) & 0x38:
                reasons.append("sal-shl")
            return "+".join(reasons)
        if op_a == op_b and op_a in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and \
                (rest_a[0] ^ rest_b[0]) == 0x10 and rest_a[1:] == rest_b[1:]:
            reasons.append("sal-shl")
            return "+".join(reasons)
    if other is not None and other.ok:
        if row.xed and row.xed.ok and other.iform.endswith("_AVX512") and \
                row.xed.iform.endswith("_MOVZXC"):
            return "xed-encoder-movzxc"
        if row.xed and row.xed.ok and row.xed.iform.endswith("_ZU") and \
                not other.iform.endswith("_ZU"):
            return "xed-encoder-drops-zu"
    return None


