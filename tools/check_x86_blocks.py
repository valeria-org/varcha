"""Cross-check relocation against the pinned iced block encoder examples.

Read only literal data in the pinned Rust test files. Neither the Rust
fixture source nor the decoded or relocated machine code is executed.
"""
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
import hashlib
import re
import sys
import varcha as v


@dataclass
class Fixture:
    key: str
    profile: v.Profile
    ip: int
    original: bytes
    base: int
    output: bytes
    policy: v.BranchPolicy
    offsets: tuple[int, ...]
    relocs: tuple[int, ...]


def tests(directory):
    sources = [path for path in sorted(directory.glob("*.rs"))]
    digest = hashlib.sha256()
    for path in sources:
        digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
    if digest.hexdigest() != "9e51cba6a6f26fe5985353de60941f8b4a4ff514f113abe4da5f21e367b527be":
        raise ValueError(f"{directory} differs from pinned iced block encoder tests")
    for path in sources:
        parts = re.split(r"#\[test\]\s*fn (\w+)\(\) \{", path.read_text(encoding="utf-8"))
        for name, body in zip(parts[1::2], parts[2::2]):
            body = re.sub(r"//[^\n]*|/\*.*?\*/", "", body)
            yield path.stem + "." + name, parts[0] + body


def fixture(key, source):
    def array(name):
        text = re.search("let " + name + r" = \[(.*?)\];", source, re.S)[1]
        text = text.replace("u32::MAX", "0xffffffff")
        return tuple(int(item, 0) for item in re.findall(r"0x[\da-fA-F_]+", text))

    consts = dict(re.findall(r"const (\w+): \w+ = ([^;]+);", source))
    args = [t.strip() for t in source.split("encode_test(")[1].split(");")[0].split(",") if t.strip()]
    ip = int(consts["ORIG_RIP"], 0)
    if args[3] == "NEW_RIP":
        base = int(consts["NEW_RIP"], 0)
    elif args[3] == "ORIG_RIP":
        base = ip
    else:
        var, sign, offset = args[3].split()
        assert var == "ORIG_RIP" and sign in ("+", "-")
        base = ip + (1 if sign == "+" else -1) * int(offset, 0)
    mode = "knc" if "DecoderOptions::KNC" in source else consts["BITNESS"]
    profile = v.Profile.named(v.Target.X86, "x86-" + mode)
    if "DecoderOptions::AMD" in args[6]:
        profile = replace(profile, options=profile.options | v.profile_options(v.Target.X86)["amd-branches"])
    exact = consts["OPTIONS"] == "BlockEncoderOptions::DONT_FIX_BRANCHES"
    return Fixture(key, profile, ip, bytes(array("original_data")), base, bytes(array("new_data")),
                   v.BranchPolicy.EXACT if exact else v.BranchPolicy.RELAX_INDIRECT,
                   array("expected_instruction_offsets"), array("expected_reloc_infos"))


def integer(data, offset, length, signed=False):
    raw = data[offset:offset + length]
    assert len(raw) == length
    return int.from_bytes(raw, "little", signed=signed)


def verify_parts(row, result, stats):
    """Check every packed span and address field, including expansion internals."""
    fields = {f.offset: f for f in result.fixups}
    assert len(fields) == len(result.fixups)
    start = 0
    for part in result.parts:
        assert part.offset == start and part.ip == row.base + start
        start += part.length
        stats["parts"] += 1
        if part.kind == v.PartKind.LITERAL:
            f = fields.pop(part.offset)
            assert f.statement == part.statement and f.kind == v.FieldKind.ABSOLUTE
            assert part.length == f.length == 8
            assert f.target == integer(result.data, part.offset, 8)
            stats["absolute"] += 1
            continue
        assert part.kind == v.PartKind.INSTRUCTION
        ins = v.decode(row.profile, result.data[part.offset:start], part.ip)
        assert ins.len == part.length and ins.available
        meta = ins.x86_details()
        for field in (meta.displacement, meta.immediate, meta.immediate2):
            if field:
                off, size = field
                assert 0 < off < off + size <= part.length
                stats["constants"] += 1
        for op in ins.operands:
            if op.kind == v.Kind.TARGET:
                target, field = op.value, meta.immediate
            elif op.kind == v.Kind.MEM and op.value.target is not None:
                target, field = op.value.target, meta.displacement
            else:
                continue
            off, length = field
            f = fields.pop(part.offset + off)
            assert (f.length, f.statement, f.target) == (length, part.statement, target)
            assert f.kind == v.FieldKind.RELATIVE and f.address_bits in (16, 32, 64)
            mask = (1 << f.address_bits) - 1
            delta = integer(result.data, f.offset, f.length, True)
            assert f.base == (part.ip + part.length) & mask
            assert (f.base + delta) & mask == f.target
            stats["relative"] += 1
    assert start == len(result.data) and not fields


def compare_pool(row, items, result):
    """Trace both inline and pooled pointers to their final destinations."""
    assert row.output != result.data
    pool = iter(row.relocs)
    pos = 0
    for i, original in enumerate(items):
        m = result.mappings[i]
        offset = row.offsets[i]
        if offset != 0xffffffff:
            assert pos == offset
            assert result.data[m.offset:m.offset + m.length] == row.output[pos:pos + m.length]
            pos += m.length
            continue
        expected = next(pool)
        target = original.operands[-1].value
        assert integer(row.output, expected - row.base, 8) == target
        parts = [p for p in result.parts if p.statement == i]
        assert parts[-1].kind == v.PartKind.LITERAL
        assert integer(result.data, parts[-1].offset, 8) == target
        entry = parts[0]
        if original.mnemonic == "call":
            assert entry.expansion == v.Expansion.CALL_INDIRECT
            assert len(parts) == 3 and result.data[m.offset + 6:m.offset + 8] == b"\xeb\x08"
        elif original.mnemonic == "jmp":
            assert entry.expansion == v.Expansion.JUMP_INDIRECT and len(parts) == 2
        elif original.mnemonic.startswith("loop") or original.mnemonic in ("jrcxz", "jecxz"):
            assert entry.expansion == v.Expansion.COUNTED_INDIRECT and len(parts) == 4
            prefix = original.bytes[:-1] + b"\x02\xeb"
            assert row.output[pos:pos + len(prefix) + 1] == prefix + b"\x06"
            assert result.data[m.offset:m.offset + len(prefix) + 1] == prefix + b"\x0e"
            pos += len(prefix) + 1
        else:
            assert entry.expansion == v.Expansion.CONDITIONAL_INDIRECT and len(parts) == 3
            # The pinned stream supplies the inverse condition, mask and prefix.
            length = entry.length
            assert row.output[pos:pos + length - 1] == result.data[m.offset:m.offset + length - 1]
            assert row.output[pos + length - 1] == 6 and result.data[m.offset + length - 1] == 14
            pos += length
        transfer = parts[0] if original.mnemonic == "call" else parts[-2]
        opcode = b"\xff\x15" if original.mnemonic == "call" else b"\xff\x25"
        assert row.output[pos:pos + 2] == result.data[transfer.offset:transfer.offset + 2] == opcode
        assert expected == row.base + pos + 6 + integer(row.output, pos + 2, 4, True)
        assert parts[-1].ip == transfer.ip + 6 + integer(result.data, transfer.offset + 2, 4, True)
        pos += 6
        assert m.length == parts[-1].offset + 8 - m.offset
    assert next(pool, None) is None
    assert all(b == 0xcc for b in row.output[pos:row.relocs[0] - row.base])


def truncated_ip(row, items):
    """The selected short Jcc clears high IP bits in these four fixtures."""
    assert row.profile.mode in (32, 64) and row.output == row.original
    dest = 0 if "bwd" in row.key else len(items) - 1
    branches = 0
    for ins, off in zip(items, row.offsets):
        if ins.mnemonic.startswith("j"):
            assert ins.operands[-1].value == items[dest].ip
            assert ins.bytes[0] == 0x66 and 0x70 <= ins.bytes[1] <= 0x7f
            disp = integer(row.output, off + 2, 1, True)
            encodes = (row.base + off + 3 + disp) & 0xffff
            actual = v.decode(row.profile, row.output[off:], row.base + off)
            assert actual.operands[0].value == encodes != row.base + row.offsets[dest]
            branches += 1
    assert branches == 16


def check(row, stats):
    items = list(v.Decoder(row.profile, row.original, row.ip))
    assert len(items) == len(row.offsets) and all(i.available for i in items)
    stats["input"] += len(items)
    sequence = items
    if row.key == "ip_rel_64.ip_rel_fwd_bwd":
        # Since cf7952d an IP-relative target that names a moved instruction
        # start follows that instruction, as iced's block encoder re-points
        # it (BLOCKS.md, data addresses in moved code). The four operands
        # name 0x8028 and 0x8000, which move to base + 0x26 and base, the
        # targets of iced's expected output. Before, they kept 0x8028 and
        # 0x8000. Explicit references to the same instructions must give
        # the same bytes.
        plain = v.assemble([v.Block(row.base, items)], branches=row.policy)
        assert [f.target for f in plain.fixups] == [row.base + 0x26, row.base] * 2
        assert plain.data == row.output
        labels = {i.ip: v.Label() for i in items}
        sequence = []
        for i in items:
            sequence.append(v.Bind(labels[i.ip]))
            if i.operands[1].kind == v.Kind.MEM:
                sequence.append(v.Reference(i, 1, labels[i.operands[1].value.target]))
            else:
                sequence.append(i)
    try:
        result = v.assemble([v.Block(row.base, sequence)], branches=row.policy)
    except v.VarchaError as error:
        if error.status != v.Status.RANGE or row.key not in {
                f"jcc_{width}.jcc_short_{direction}_os" for width in (32, 64)
                for direction in ("fwd", "bwd")}:
            raise
        assert error.statement == int("bwd" in row.key)
        truncated_ip(row, items)
        stats["refused"] += 1
        return
    verify_parts(row, result, stats)
    moved = [m for m in result.mappings if m.source_ip is not None]
    assert len(moved) == len(items)
    parts = {p.offset: p for p in result.parts}
    offset = 0
    for ins, m, expected in zip(items, moved, row.offsets):
        assert (m.source_ip, m.source_len) == (ins.ip, ins.len)
        assert m.offset == offset and m.ip == row.base + offset
        part = parts[m.offset]
        assert part.statement == m.index and m.block == 0
        assert (expected == 0xffffffff) == (part.expansion != v.Expansion.NONE)
        if expected != 0xffffffff and not row.relocs:
            assert expected == offset
        offset += m.length
        stats["mapped"] += 1
    assert offset == len(result.data)
    if row.relocs:
        compare_pool(row, items, result)
        stats["pooled"] += 1
    else:
        assert result.data == row.output
        stats["identical"] += 1


def misc(name, source):
    """Check corresponding API behavior for the ten non-table tests."""
    if name in ("encode_zero_blocks", "encode_zero_instructions"):
        for bits in (16, 32, 64):
            blocks = [] if name == "encode_zero_blocks" else [v.Block(0, [])]
            assert v.assemble(blocks) == v.Assembly(b"", ())
    elif name.startswith(("encode_with_invalid_bitness_", "encode_slice_with_invalid_bitness_")):
        # The profile belongs to the instruction in Varcha. Invalid modes
        # are rejected before there is an instruction to put in a block.
        bits = int(name.split("_")[-1])
        try:
            v.decode(v.Profile(v.Target.X86, bits), b"\x90")
        except v.VarchaError as error:
            assert error.status == v.Status.PROFILE
        else:
            raise AssertionError(name)
    elif name == "encode_declare_byte":
        pairs = re.findall(r"\(vec!\[(.*?)\], vec!\[(.*?)\]\)", source)
        assert len(pairs) == 3
        for data, expected in pairs:
            raw = bytes(int(x, 0) for x in data.split(","))
            assert len(raw) in (1, 5, 16)
            nop = v.x86_select("nop")
            out = v.assemble([v.Block(1 << 63, [nop, raw, nop])])
            assert out.data == bytes(int(x, 0) for x in expected.split(","))
            assert out.parts[1].kind == v.PartKind.DATA and not out.fixups
    elif name == "encode_rip_rel_mem_op":
        addr = 0x123456789abcdef1
        ins = v.x86_select("add", v.x86_gpr(1, 32), v.Memory(width=32, target=addr))
        out = v.assemble([v.Block(0x12345678abcdef02, [ins])])
        assert out.data == bytes.fromhex("030de9efeeee")
        f, = out.fixups
        assert (f.offset, f.length, f.target) == (2, 4, addr)
    elif name in ("default_args", "verify_result_vectors"):
        old, base = 0x123456789abcde00, 1 << 63
        def block(data, k):
            return v.Block(base + (k << 60), v.Decoder(v.Target.X86, bytes.fromhex(data), old + (k << 60)))
        if name == "default_args":
            blocks = [block("b000eb09b001e903000000b002", 0)]
            try:
                v.assemble(blocks)
            except v.VarchaError as error:
                assert error.status == v.Status.RANGE
            else:
                raise AssertionError("an indirect transfer needs explicit permission")
            out = v.assemble(blocks, branches=v.BranchPolicy.INDIRECT)
            assert len(out.mappings) == 5 and len(out.data) == 34
            assert [f.target for f in out.fixups if f.kind == v.FieldKind.ABSOLUTE] == [old + 13, old + 14]
        else:
            for n in (1, 2):
                blocks = [block("90" * k + "e95678a55a", k) for k in range(n)]
                out = v.assemble(blocks, branches=v.BranchPolicy.INDIRECT)
                assert len(out.mappings) == 2 * n - 1
                assert len(out.fixups) == 2 * n
                for k, b in enumerate(blocks):
                    assert out.block_bytes(k)[:k + 6] == b"\x90" * k + bytes.fromhex("ff2500000000")
                    addr = old + (k << 60) + k + 5 + 0x5aa57856
                    assert out.fixups[2 * k + 1].target == addr
                    assert integer(out.block_bytes(k), k + 6, 8) == addr
    else:
        raise AssertionError(name)


def main():
    if len(sys.argv) != 2 or not __debug__:
        raise SystemExit("use python tools/check_x86_blocks.py ICED_BLOCK_ENC_TESTS with assertions enabled")
    stats = Counter()
    for key, source in tests(Path(sys.argv[1])):
        try:
            if key.startswith("misc."):
                misc(key[5:], source)
                stats["api"] += 1
            else:
                check(fixture(key, source), stats)
        except Exception as error:
            raise AssertionError(key) from error
    print("iced block encoder", dict(stats))
    assert stats == Counter(identical=116, pooled=7, refused=4, api=10,
                            input=2224, mapped=2092, parts=2240, relative=1045,
                            absolute=47, constants=2259)


if __name__ == "__main__":
    main()
