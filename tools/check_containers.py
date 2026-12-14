"""Exercise CIL, Lua, LuaJIT and WebAssembly through an installed Varcha wheel.

Pass the directory containing the fNET and fLUA reference checkouts.
Never execute the bytecode or import a module from the fixture trees.
"""
from pathlib import Path
import argparse
import json
import struct
from varcha import Block, Decoder, assemble, wasm_from_encoding, wasm_gc_make, wasm_ref_eq, wasm_select
from varcha import CilMethod, LuaChunk, Profile, Status, Target, VarchaError, WasmModule
from varcha import CilPrefix, CilPrefixKind, Operand, cil_operators
from varcha import JitChunk, JitFlags, JitChild, JitTable, JitCData, JitCType


def cil(root):
    profile = Profile.named(Target.CIL, "dotnet-static-virtual")
    operators = {op.code: op for op in cil_operators(profile)}
    methods = physical = grouped = switches = references = 0
    # Independent ECMA-335 metadata operand classes. PEReader supplies
    # physical opcode and operand values, including grouped prefixes.
    classes = {
        1: (0x70, 0x71, 0x74, 0x75, 0x79, 0x81, 0x8c, 0x8d, 0x8f, 0xa3, 0xa4, 0xa5,
            0xc2, 0xc6, 0xfe15, 0xfe16, 0xfe1c),
        2: (0x27, 0x28, 0x6f, 0x73, 0xfe06, 0xfe07),
        3: range(0x7b, 0x81), 4: (0x72,), 5: (0x29,), 6: (0xd0,),
    }
    token_kinds = {op: kind for kind, codes in classes.items() for op in codes}
    for folder in ("", "framework2", "framework4", "net5", "net8", "net9"):
        data = (root / folder / "runtime-corpus.bin").read_bytes()
        assert data[:4] == b"FNET"
        at = 4
        while at < len(data):
            token, length = struct.unpack_from("<II", data, at)
            at += 8
            code = data[at:at+length]
            at += length
            count, = struct.unpack_from("<I", data, at)
            at += 4
            records = {}
            expected = []
            sites = []
            materialized = []
            prefixes = []
            group_start = 0
            for _ in range(count):
                pos, size, op, value = struct.unpack_from("<IIHQ", data, at)
                at += 18
                if op == 0x45:
                    switches += 1
                    values = struct.unpack_from(f"<{value}I", data, at)
                    at += 4 * value
                    args = tuple(Operand.target(t) for t in values)
                elif op in range(0x2b, 0x45) or op in (0xdd, 0xde):
                    args = (Operand.target(value),)
                elif op in (0x1f, 0x20, 0x21):
                    args = (Operand.signed(value - (1 << 64) if value >= 1 << 63 else value),)
                elif op in (0x22, 0x23):
                    args = (Operand.imm(value),)
                elif op in token_kinds or op in range(0x0e, 0x14) or op in range(0xfe09, 0xfe0f):
                    args = (Operand.index(value),)
                else:
                    args = ()
                records[pos] = (op, pos + size)
                if op in token_kinds:
                    expected.append((value, token_kinds[op]))
                    sites.append(pos + size - 4)
                if op in (0xfe12, 0xfe13, 0xfe14, 0xfe16, 0xfe19, 0xfe1e):
                    prefixes.append(CilPrefix(CilPrefixKind(op), value))
                else:
                    view = operators[op].select(*args, ip=group_start)
                    if prefixes:
                        view = view.with_cil_prefixes(prefixes)
                        prefixes.clear()
                    assert view.encode() == code[group_start:pos+size], (folder, token, pos)
                    materialized.append(view)
                    group_start = pos + size
            assert not prefixes and group_start == length
            assert assemble([Block(0, materialized)]).data == code
            # PEReader supplies the IL stream only. Synthesize a header and
            # move every instruction by one byte without changing distances.
            header = struct.pack("<HHII", 0x3003, 8, length, 0)
            method = CilMethod.parse(header + code, profile)
            assert [(t.value, int(t.kind)) for t in method.tokens()] == expected, (folder, token)
            actual = method.token_sites()
            assert [(s.offset - len(header), s.token.value, int(s.token.kind)) for s in actual] == [
                (pos, value, kind) for pos, (value, kind) in zip(sites, expected, strict=True)]
            # Substitute synthetic, shape-compatible rows at the PEReader
            # byte offsets. No row resolution or invocation is involved.
            changes = [value + 1 if value & 0xffffff != 0xffffff else value - 1
                       for value, _ in expected]
            updated = bytearray(code)
            for pos, value in zip(sites, changes, strict=True):
                struct.pack_into("<I", updated, pos, value)
            assert method.replace_tokens(changes).data == header + updated
            references += len(expected)
            mapping = {}
            for i in method.instructions():
                assert records[i.ip + i.opcode_offset] == (i.code, i.ip + len(i.bytes)), (folder, token, i)
                fresh = materialized[len(mapping)]
                assert (fresh.operands, fresh.effects, fresh.flow) == (i.operands, i.effects, i.flow)
                mapping[i.ip] = i.ip + 1
            assert len(mapping) == method.instruction_count
            shifted = b"\0" + code
            assert method.replace_code(shifted, mapping, remap_branches=True).code == shifted
            methods += 1
            physical += count
            grouped += len(mapping)
        assert at == len(data)
    assert (methods, physical, switches) == (3056, 66130, 40)
    print(f"CIL {methods} methods, {physical} physical and {grouped} grouped instructions, "
          f"{switches} switches, {references} metadata tokens")


def lua(root):
    chunks = prototypes = instructions = 0
    for mode in range(51, 55):
        for suffix in ("", "-stripped"):
            data = (root / f"common{mode}{suffix}.luac").read_bytes()
            chunk = LuaChunk.parse(data)
            assert chunk.profile.mode == mode
            chunks += 1
            for index in range(chunk.prototype_count):
                p = chunk.prototype(index)
                assert p.splice(0, len(p.code), p.code).data == data
                assert len(p.lines) == len(p.instructions)
                assert all((line is None) == bool(suffix) for line in p.lines)
                assert b"".join(i.replay() for i in p.instructions) == p.code
                for i in p.instructions:
                    assert i.encode() == i.replay() and i.format()
                    if i.mnemonic == "CLOSURE":
                        child = chunk.prototype(p.children[i.operands[1].value])
                        assert child.parent == index
                        for slot in range(child.upvalue_count):
                            capture = p.capture(slot, site=i.ip)
                            if mode != 51:
                                assert capture == child.capture(slot)
                prototypes += 1
                instructions += len(p.instructions)
    assert (chunks, instructions) == (8, 406)
    print(f"Lua {chunks} chunks, {prototypes} prototypes, {instructions} grouped instructions")


def jit(root):
    instructions = prototypes = 0
    for label in ("common-luajit", "common-luajit-stripped", "bitops-luajit",
                  "ffi-luajit", "numbers-luajit"):
        data = (root / f"{label}.luac").read_bytes()
        chunk = JitChunk.parse(data)
        assert chunk.profile.mode == (211 if label.startswith("bitops") else 210)
        assert bool(chunk.flags & JitFlags.STRIP) == label.endswith("stripped")
        assert chunk.prototype().index == chunk.prototype_count - 1
        for index in range(chunk.prototype_count):
            p = chunk.prototype(index)
            assert p.splice(0, len(p.code), p.code).data == data
            assert len(p.lines) == len(p.instructions)
            assert p.has_debug == all(n is not None for n in p.lines)
            info = p.debug_info()
            assert (info is not None) == p.has_debug
            if info is not None:
                assert p.rewrite_with_debug(p.code, info).data == data
                assert info.lines == p.lines
                assert info.upvalue_names == tuple(uv.name for uv in p.upvalues)
                assert tuple(l.name for l in info.locals) == tuple(l.name for l in p.locals)
            assert b"".join(i.encode() for i in p.instructions) == p.code
            for i in p.instructions:
                assert i.render().text == i.format()
                if i.mnemonic in ("FORL", "ITERL"):
                    loop = p.for_loop(i.ip)
                    assert p.for_loop(loop.prep) == p.for_loop(loop.step) == loop
                    assert loop.generic == (i.mnemonic == "ITERL")
                if i.mnemonic == "FNEW":
                    child = p.gc_constants[i.operands[1].value]
                    assert isinstance(child, JitChild) and child.index in p.children
                    assert chunk.prototype(child.index).parent == p.index
            if label == "ffi-luajit" and index == 0:
                assert p.numbers == (1.25,)
                assert p.gc_constants[:3] == (JitCData(JitCType.I64, 123456789012345),
                                              JitCData(JitCType.U64, 123456789012345),
                                              JitCData(JitCType.COMPLEX, 2.5j))
                table = p.gc_constants[3]
                assert isinstance(table, JitTable) and table.array == (None, 1, False, b"abc")
                assert dict(table.pairs) == {12: 3.5, b"key": b"value"}
            if label == "common-luajit" and index == 0:
                assert p.upvalues[0].name == b"total" and p.locals[0].name == b"b"
                assert p.lines[0] == 10
            moved = p.splice(0, 0, bytes((18, 0, 0, 0)), drop_locations=True)
            changed = moved.prototype(index)
            assert not changed.has_debug and changed.code[4:] == p.code
            assert changed.instructions[0].mnemonic == "MOV"
            prototypes += 1
            instructions += len(p.instructions)
    assert (prototypes, instructions) == (11, 121)
    print(f"LuaJIT 5 chunks, {prototypes} prototypes, {instructions} instructions")


def wasm_layout(profile, module, counts):
    """Rebuild validated function bodies using fresh records and structured depths."""
    for k, body in enumerate(module.bodies):
        built = []
        encoded = bytearray()
        scope = [0]  # implicit function label
        for i in body.instructions():
            fresh = wasm_from_encoding(profile, i.replay())
            assert not fresh.bytes and fresh.advance == len(i.encode())
            assert (fresh.operands, fresh.flow, fresh.effects) == (i.operands, i.flow, i.effects)
            assert fresh.encode() == i.encode()
            selected = wasm_select(profile, i.mnemonic, *i.operands, code=i.code)
            assert selected == fresh
            mapped = selected.wasm_remap({})
            assert mapped.operands == i.operands or i.code == 31
            if i.code in (12, 13, 14, 31, 0xd5, 0xd6, 0xfb18, 0xfb19):
                depths = i.wasm_depths()
                assert depths == fresh.wasm_depths() == mapped.wasm_depths()
                labels = [scope[-1-depth] for depth in depths]
                named = mapped.with_wasm_labels(scope, labels)
                mapped = mapped.with_wasm_depths(depths)
                assert named == mapped
                assert mapped.wasm_depths() == depths
                counts[2] += 1
            if i.code in (2, 3, 4, 31):  # catches refer to the enclosing scope
                scope.append(counts[1] + 1)
            elif i.code == 11:
                scope.pop()
            built.append(mapped)
            encoded.extend(mapped.encode())
            counts[1] += 1
        assert not scope
        packed = assemble([Block(8192, tuple(built))])
        assert packed.data == encoded
        assert all(m.source_ip is None and not m.source_len for m in packed.mappings)
        counts[0] += 1
        if k == 0:
            module.replace_checked(0, packed.data).validate()
            counts[3] += 1


def wasm(root, profile, expected, *, check_gc=False, rebuild=False):
    """Compare WABT or wasm-tools binary expectations and revalidate edits."""
    valid = invalid = malformed = edited = 0
    gc = [0] * 32
    counts = [0] * 4
    for path in sorted(root.glob("*.json")):
        for case in json.loads(path.read_bytes())["commands"]:
            if "filename" not in case or case.get("module_type") == "text":
                continue
            kind = case["type"]
            ok = kind in ("module", "module_definition", "assert_uninstantiable", "assert_unlinkable")
            assert ok or kind in ("assert_invalid", "assert_malformed")
            source = (root / case["filename"]).resolve()
            assert source.is_relative_to(root.resolve())
            try:
                module = WasmModule.parse(source.read_bytes(), profile)
                module.validate()
            except VarchaError as error:
                # Resource and caller errors do not establish that the module was rejected.
                if ok or error.status not in (Status.INVALID, Status.OPERAND, Status.RANGE,
                                              Status.CONTEXT, Status.PROFILE, Status.TRUNCATED,
                                              Status.UNSUPPORTED, Status.OVERFLOW):
                    raise
                invalid += kind == "assert_invalid"
                malformed += kind == "assert_malformed"
                continue
            assert ok, case
            valid += 1
            if rebuild:
                wasm_layout(profile, module, counts)
            if check_gc:
                for body in module.bodies:
                    for i in Decoder(profile, body.expression):
                        if 0xfb00 <= i.code <= 0xfb1e:
                            sub = i.code & 255
                            gc[sub] += 1
                            made = wasm_gc_make(sub, i.wasm_gc_immediate(), profile)
                        elif i.code == 0xd3:
                            gc[31] += 1
                            made = wasm_ref_eq(profile)
                        else:
                            continue
                        assert made.operands == i.operands and made.encode() == i.replay(), (path, i)
            if module.bodies:
                body = module.bodies[0]
                expr = b"\x01" + body.expression
                moved = module.replace_checked(0, expr)
                moved.validate()
                assert moved.bodies[0].expression == expr
                assert moved.bodies[0].locals == body.locals
                assert [b.data for b in moved.bodies[1:]] == [b.data for b in module.bodies[1:]]
                assert [s.data for s in moved.sections if s.id != 10] == [
                    s.data for s in module.sections if s.id != 10]
                edited += 1
    if rebuild:
        assert counts == [8686, 49822, 993, 1878], counts
        print(f"Wasm {root.name} layout checked {counts[0]} bodies, {counts[1]} operators, "
              f"{counts[2]} depth records and {counts[3]} module replacements")
    if check_gc:
        assert all(gc) and sum(gc) == 555, gc
        print(f"Wasm {root.name} rebuilt {sum(gc)} GC records across {len(gc)} IDs")
    assert (valid, invalid, malformed, edited) == expected, (root, valid, invalid, malformed, edited)
    print(f"Wasm {root.name} {valid} valid, {invalid} invalid, {malformed} malformed, {edited} checked edits")


def wasm_extensions(root):
    # Separate revisions and scopes. Some SIMD test files overlap.
    for subdir, options, expected in (
            ("core2-v3", 0, (1243, 1477, 719, 936)),
            ("simd-v3", 0, (473, 669, 0, 470)),
            ("relaxed-simd-v3", 4, (8, 0, 0, 8)),
            ("memory64-v3", 3, (308, 373, 1, 219)),
            ("multi-memory-v3", 2, (120, 2, 2, 54)),
            ("simd3-v3", 2, (474, 669, 0, 471))):
        wasm(root / subdir, Profile(Target.WASM, 2, options), expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("references", type=Path)
    parser.add_argument("--mvp", type=Path, help="Manifest directory produced by verify_mvp")
    parser.add_argument("--wasm-extensions", type=Path, help="Parent of the six later WABT manifest directories")
    parser.add_argument("--wasm-proposals", type=Path,
                        help="Parent of threads-v1 and tail-call-v1 from verify_mvp")
    parser.add_argument("--wasm-exceptions", type=Path,
                        help="Directory of WG 3.0 exception manifests from verify_mvp")
    parser.add_argument("--wasm-function-references", type=Path,
                        help="Directory of WG 3.0 typed reference manifests from verify_mvp")
    parser.add_argument("--wasm-extended-const", type=Path, help="Four WG 3.0 initializer manifests")
    parser.add_argument("--wasm-gc", type=Path, help="WG 3.0 GC and exception manifests")
    parser.add_argument("--wasm-core3-all", type=Path, help="All 258 WG 3.0 core manifests")
    parser.add_argument("--wasm-core3", type=Path, help="WG 3.0 non-GC root scripts from verify_mvp")
    args = parser.parse_args()
    base = args.references
    if not __debug__:
        raise SystemExit("Run without -O to enable comparisons")
    cil(base / "fNET/tests/data")
    lua(base / "fLUA/tests/fixtures")
    jit(base / "fLUA/tests/fixtures")
    if args.mvp:
        wasm(args.mvp, Profile.named(Target.WASM, "mvp"), (877, 989, 661, 644))
    if args.wasm_extensions:
        wasm_extensions(args.wasm_extensions)
    if args.wasm_proposals:
        wasm(args.wasm_proposals / "threads-v1", Profile.named(Target.WASM, "wasm-threads"), (5, 93, 0, 5))
        wasm(args.wasm_proposals / "tail-call-v1", Profile.named(Target.WASM, "wasm-tail-call"), (6, 27, 0, 6))
    if args.wasm_exceptions:
        eh = Profile.named(Target.WASM, "wasm-exceptions")
        tail = Profile.named(Target.WASM, "wasm-tail-call")
        wasm(args.wasm_exceptions, Profile(Target.WASM, 2, eh.options | tail.options), (8, 14, 0, 6))
    if args.wasm_function_references:
        refs = Profile.named(Target.WASM, "wasm-function-references")
        tail = Profile.named(Target.WASM, "wasm-tail-call")
        eh = Profile.named(Target.WASM, "wasm-exceptions")
        wasm(args.wasm_function_references,
             Profile(Target.WASM, 2, refs.options | tail.options | eh.options), (48, 80, 0, 32))
    if args.wasm_extended_const or args.wasm_core3 or args.wasm_gc or args.wasm_core3_all:
        def combined(*names):
            bits = 0
            for name in names:
                bits |= Profile.named(Target.WASM, name).options
            return Profile(Target.WASM, 2, bits)

        base = ("multi-memory", "wasm-function-references", "wasm-extended-const")
        if args.wasm_extended_const:
            wasm(args.wasm_extended_const, combined(*base), (145, 93, 4, 87))
        if args.wasm_core3:
            wasm(args.wasm_core3, combined(*base, "wasm-exceptions", "wasm-tail-call"),
                 (1246, 1295, 707, 849))
        gc = (*base, "wasm-exceptions", "wasm-tail-call", "wasm-gc")
        if args.wasm_gc:
            wasm(args.wasm_gc, combined(*gc), (150, 91, 1, 108), check_gc=True)
        if args.wasm_core3_all:
            wasm(args.wasm_core3_all, combined(*gc, "memory64", "relaxed-simd"),
                 (2476, 2703, 711, 1878), check_gc=True, rebuild=True)
