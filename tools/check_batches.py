"""Compare full, summary and x86 field batches with one-at-a-time decoding.

Run `python -I tools/check_batches.py` with Varcha installed. No reference
checkout or third-party packages are required by default. Seed 236 covers
all named presets, default profiles and x86 processor selections.
Pass --iced-fields for an additional pinned x86 offset comparison.
"""
import argparse
import hashlib
from pathlib import Path
import random

from varcha import (Decoder, Kind, Profile, Radix, Symbol, Syntax, Target,
                    TokenRole, VarchaError, presets, x86_processors)


SEED = 236
START_IP = (1 << 64) - 4
LIMITS = (0, 1, 2, 17, 1_000_000_000)


MAX_EVIDENCE = {
    Target.X86: 15,
    Target.ARM: 4,
    Target.MIPS: 4,
    Target.POWER: 8,
    Target.EVM: 33,
    Target.LUA: 8,
    Target.CPYTHON: 28,
    Target.WASM: 32,
    Target.CIL: 32,
    Target.RISCV: 4,
}


def samples(rng, target):
    if target == Target.X86:
        yield bytes.fromhex("f00f0d08 660f1f840000000000 f4 0f0b")
        yield bytes.fromhex("f2f00108 f38708 0f0d10 0f0dc8 0f1d4010")
        yield bytes.fromhex("f00f0d8c48ff")
        yield bytes.fromhex("82c001 d6 f0f20fc708 0fc7c8 90")
        yield bytes.fromhex("6467f2f348a7 f36d f26f f0f3aa c5f890d3 c4e249e010")
    elif target == Target.ARM:
        yield bytes.fromhex("06fd6448 ff036378 e380e519 85308199")
        yield bytes.fromhex("00f039d5 20122000 83112000 03102000")
    yield b""
    yield bytes(256)
    yield b"\xff" * 100
    yield bytes.fromhex("6212dd42204801")
    for _ in range(80):
        yield rng.randbytes(rng.randrange(1, 70))


def failure(exc):
    return type(exc), exc.status, exc.offset, exc.needed, exc.ip


def single(stream, limit):
    complete = []
    for _ in range(limit):
        # A nonempty batch ends normally at a clean chunk boundary, even
        # without final input. An empty non-final chunk still asks for data.
        if complete and not stream.can_decode:
            break
        try:
            item = stream.decode()
        except VarchaError as exc:
            return tuple(complete), failure(exc)
        if item is None:
            break
        complete.append(item)
    return tuple(complete), None


def collect(method, limit):
    try:
        return method(limit), None
    except VarchaError as exc:
        return exc.partial, failure(exc)


def expected_summary(item):
    return (item.origin.ip, item.origin.position, item.code, len(item.bytes),
            item.advance, item.flow, item.available)


def actual_summary(row):
    return (row.ip, row.position, row.code, row.length, row.advance, row.flow, row.available)


def physical(row):
    return (row.prefix_len, row.opcode, row.modrm, row.sib, row.displacement,
            row.immediate, row.immediate2)


def check_render(item):
    """Cross-check default spans, syntax changes and address lookup by slot."""
    refs = {}
    names = {0: "unused"}
    for slot, op in enumerate(item.operands):
        if op.kind == Kind.TARGET:
            refs[slot] = op.value
        elif op.kind == Kind.MEM and op.value.target is not None:
            refs[slot] = op.value.target
        elif op.kind in (Kind.IMM, Kind.INDEX, Kind.DEPTH):
            names[op.value] = "unused"
    for address in refs.values():
        names[address] = Symbol(f"λ_{address:x}", -1)
    syntaxes = Syntax if item.profile.target == Target.X86 else [Syntax.DEFAULT]
    for syntax in syntaxes:
        plain = item.render(syntax)
        if plain.text != item.format(syntax):
            raise AssertionError(("plain", item, syntax, plain))
        custom = item.render(syntax, symbols=names, aliases=False, radix=Radix.HEX,
                             uppercase_mnemonics=True, uppercase_registers=True)
        for view in (plain, custom):
            pos = 0
            for t in view.tokens:
                if (not t.text or pos != t.offset or
                        (t.operand is not None and not 0 <= t.operand < len(item.operands))):
                    raise AssertionError(("span", item, syntax, view, t))
                pos += len(t.text.encode("utf-8"))
            if "".join(t.text for t in view.tokens) != view.text:
                raise AssertionError(("text", item, syntax, view))
            if not any(t.role == TokenRole.MNEMONIC for t in view.tokens):
                raise AssertionError(("mnemonic", item, syntax, view))
        found = [(t.operand, t.text) for t in custom.tokens if t.role == TokenRole.SYMBOL]
        expected = [(slot, names[addr].name) for slot, addr in refs.items()]
        if sorted(found) != sorted(expected):
            raise AssertionError(("symbol", item, syntax, custom, expected))
    return len(syntaxes) * 2, len(refs) * len(syntaxes)


def compare(profile, data, final, diagnostic_counts):
    one, full, compact = (Decoder(profile, data, START_IP, final_input=final)
                          for _ in range(3))
    fields = Decoder(profile, data, START_IP, final_input=final) if profile.target == Target.X86 else None
    for limit in LIMITS:
        before = one.cursor
        expected, status = single(one, limit)
        items, batch_status = collect(full.batch, limit)
        rows, scan_status = collect(compact.scan, limit)
        checks = (
            ("batch status", batch_status, status),
            ("scan status", scan_status, status),
            ("batch cursor", full.cursor, one.cursor),
            ("scan cursor", compact.cursor, one.cursor),
            ("batch snapshots", items, expected),
            ("summary fields", tuple(map(actual_summary, rows)),
             tuple(map(expected_summary, expected))),
        )
        if fields is not None:
            indexed, field_status = collect(fields.scan_x86_fields, limit)
            checks += (
                ("x86 fields status", field_status, status),
                ("x86 fields cursor", fields.cursor, one.cursor),
                ("x86 fields metadata", tuple((actual_summary(r), r.modifiers) for r in indexed),
                 tuple((expected_summary(i), i.modifiers) for i in expected)),
                ("x86 physical spans", tuple(map(physical, indexed)),
                 tuple(physical(i.x86_details()) for i in expected)),
            )
        for field, got, want in checks:
            if got != want:
                raise AssertionError(
                    f"{field} differs for {profile!r}, final={final}, limit={limit}, "
                    f"before={before!r}, input={data.hex()}\n"
                    f"observed {got!r}\nexpected {want!r}"
                )
        if status is not None:
            at = one.cursor
            detail = one.diagnose()
            if detail is None or one.cursor != at or detail.cursor != at:
                raise AssertionError(("diagnostic cursor", at, detail, one.cursor))
            if (detail.status, at.position, detail.needed, at.ip) != status[1:]:
                raise AssertionError(("diagnostic failure", detail, status))
            evidence = detail.evidence
            max_len = MAX_EVIDENCE[profile.target]
            if len(evidence) > max_len or not data.startswith(evidence, at.position):
                raise AssertionError(("diagnostic evidence", detail, data.hex()))
            for stream in (full, compact, fields):
                if stream is not None and (stream.diagnose() != detail or stream.cursor != at):
                    raise AssertionError(("batch diagnostic", detail, stream.cursor))
            diagnostic_counts[profile.target] += 1
        yield expected
        if status is not None or not one.can_decode:
            break


def iced_fields(root):
    """Check all explicit constant offsets on positive default-option iced inputs."""
    digest = hashlib.sha256()
    counts = []
    for mode in (16, 32, 64):
        profile = Profile.named(Target.X86, f"x86-{mode}")
        positives = fields = 0
        for stem in ("DecoderTest", "DecoderTestMisc"):
            path = root / f"{stem}{mode}.txt"
            # Normalize line endings for checkouts on different hosts.
            text = path.read_text(encoding="utf-8")
            digest.update(text.encode("utf-8"))
            for line, raw in enumerate(text.splitlines(), 1):
                if not raw or raw.startswith("#"):
                    continue
                columns = raw.split(",")
                if columns[1].strip() == "INVALID" or "decopt=" in raw:
                    continue
                positives += 1
                offsets = [word[3:] for word in raw.split() if word.startswith("co=")]
                if not offsets:
                    continue
                annotation, = offsets
                want = tuple(map(int, annotation.split(";")))
                data = bytes.fromhex(columns[0])
                try:
                    row, = Decoder(profile, data).scan_x86_fields(1)
                except VarchaError as error:
                    raise AssertionError(f"{path.name}:{line} {data.hex()} rejected") from error
                actual = tuple(value for pair in (row.immediate, row.immediate2, row.displacement)
                               for value in (pair or (0, 0)))
                if actual != want or row.length != len(data):
                    raise AssertionError(f"{path.name}:{line} {data.hex()} {row} expected {want}")
                fields += 1
        counts.append((positives, fields))
    if digest.hexdigest() != "7f087e821ad8cd66b08def2364e231db9ab8411624245642f203889d5d1982e5":
        raise ValueError("use the iced Decoder fixtures pinned in benchmarks/comparison/OPTIONS.md")
    if counts != [(18994, 9769), (18995, 9769), (29668, 10523)]:
        raise AssertionError(counts)
    print(f"iced physical offsets by mode (default positives, annotated) {counts}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iced-fields", type=Path, metavar="DECODER_DIR",
                        help="also check positive default-option rows with co= physical spans")
    args = parser.parse_args()
    if args.iced_fields:
        iced_fields(args.iced_fields)
    rng = random.Random(SEED)
    profiles = rounds = instructions = renderings = labels = x86_fields = 0
    seen = set()
    diagnostic_counts = dict.fromkeys(Target, 0)
    assert set(Target) == set(MAX_EVIDENCE)
    for target in Target:
        # Exercise default discovery even when it duplicates a named preset.
        models = [cpu.profile for cpu in x86_processors().values()] if target == Target.X86 else []
        for profile in (*presets(target).values(), Profile.default(target), *models):
            profiles += 1
            for data in samples(rng, target):
                for final in (False, True):
                    for items in compare(profile, data, final, diagnostic_counts):
                        rounds += 1
                        instructions += len(items)
                        if target == Target.X86:
                            x86_fields += len(items)
                        for item in items:
                            if item not in seen:
                                seen.add(item)
                                views, references = check_render(item)
                                renderings += views
                                labels += references
    print(f"seed={SEED} profiles={profiles} rounds={rounds} instructions={instructions}")
    print(f"unique={len(seen)} renderings={renderings} symbolic_references={labels}")
    print(f"x86_field_rows={x86_fields}")
    print("diagnostics", {key.name: n for key, n in diagnostic_counts.items()})
    assert all(diagnostic_counts.values())


if __name__ == "__main__":
    main()
