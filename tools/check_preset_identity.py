"""Pin public form identity and availability for each native preset.

Use with an installed wheel. External corpora supply inputs only. The output
records Varcha behavior and does not infer a CPU feature set from a decoder.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import csv
import difflib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys

from varcha import Decoder, Summary, Target, VarchaError, presets, x86_processors

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "coverage" / "native-presets.csv"
sys.path.insert(0, str(ROOT / "tools"))
import check_aarchmrs as arm  # noqa: E402


def fingerprint(rows):
    digest = hashlib.sha256()
    for row in rows:
        digest.update(("\t".join(map(str, row)) + "\n").encode())
    return digest.hexdigest()


def xed(path):
    # Use the oracle's columns only. The other columns describe a particular
    # Varcha run and would bias the sample toward matching implementations.
    groups = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as stream:
        for record in csv.DictReader(stream, delimiter="\t"):
            form, data = record["iform"], record["input"]
            groups[int(record["mode"])].append((data, form, record["slot"], record["chip"]))
    assert sorted(groups) == [16, 32, 64]
    assert sum(map(len, groups.values())) == 129862
    assert sum(len({r[1] for r in rows}) for rows in groups.values()) == 24277
    return {mode: sorted(rows) for mode, rows in groups.items()}


def a64(path, llvm23):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != arm.DIGEST:
        raise ValueError("use AARCHMRS 2026-03_rel build 751 Instructions.json")
    if "LLVM version 21.1.0" not in subprocess.check_output(["llvm-mc", "--version"], text=True):
        raise ValueError("requires LLVM MC 21.1.0")
    trees = {t["name"]: t for t in json.loads(data)["instructions"]}
    out = {}
    for mode_name, width, want_rows, want_words in (
        ("A64", 64, 4349, 46379),
        ("A32", 32, 1099, 9242),
        ("T32", 16, 1121, 9750),
    ):
        rows = list(arm.inventory(trees[mode_name]))
        assert len(rows) == len({n["name"] for _, n in rows}) == want_rows
        samples = [list(arm.probes(mode_name, n)) for _, n in rows]
        candidates = dict.fromkeys(raw for group in samples for raw in group)
        verified = arm.oracle(mode_name, candidates)
        if mode_name in ("A64", "T32"):
            arm.oracle23(llvm23, mode_name, rows, samples, verified)
        associations = []
        for (_, node), group in zip(rows, samples, strict=True):
            allowed = set(arm.names(node))
            matching = {
                raw for raw in group
                if any(arm.matches(mode_name, op, allowed) for op in verified.get(raw, ()))
            }
            assert matching, (mode_name, node["name"])
            for raw in matching:
                associations.append((raw.hex(), node["name"], "-", "-"))
        assert len({r[0] for r in associations}) == want_words, (mode_name, len({r[0] for r in associations}))
        out[width] = sorted(associations)
    return out


def observe(profile, data):
    full, compact = Decoder(profile, data), Decoder(profile, data)
    try:
        i = full.decode()
    except VarchaError as error:
        try:
            compact.scan(1)
        except VarchaError as other:
            assert error.status == other.status and error.needed == other.needed
            assert full.cursor == compact.cursor and not compact.position and not other.partial
            return ("error", error.status.name, error.needed, "-", "-", "-", "-", "-", "-")
        raise AssertionError(("scan accepted a rejected input", profile, data.hex())) from error
    entry, = compact.scan(1)
    assert i and i.profile == profile and i.bytes and data.startswith(i.bytes)
    assert i.replay() == i.bytes and full.cursor == compact.cursor
    assert entry == Summary(0, 0, len(i.bytes), i.advance, i.code, i.flow, i.available)
    state = "available" if i.available else "unavailable"
    if i.bytes != data:
        state = "shorter"
    return (state, i.code, len(i.bytes), i.advance, i.opcode_offset, i.mnemonic,
            int(i.flow), int(i.available), i.modifiers)


def record(name, p, source, table, diagnostics, cpu=None):
    p.validate()
    spec = (name, int(p.target), p.mode, p.options, p.extensions, p.extensions_1, p.extensions_2)
    counts, ids, inputs = Counter(), set(), set()
    failures, shorter = {}, {}
    cpu_spec = (cpu.vendor, int(cpu.flags), cpu.archive or "-") if cpu else ()
    names = defaultdict(set)
    identities = {}
    for hx, form, _, _ in source:
        ids.add(form)
        inputs.add(hx)

    def results():
        yield (*spec, *cpu_spec)
        for hx in sorted(inputs):
            try:
                row = observe(p, bytes.fromhex(hx))
            except Exception:
                print(name, hx, file=sys.stderr)
                raise
            counts[row[0]] += 1
            if row[0] == "error":
                failures[hx] = row[1]
            else:
                code, mnemonic, modifiers = row[1], row[5], row[8]
                key = (code, modifiers)
                other = identities.setdefault(key, mnemonic)
                if other != mnemonic:
                    assert (
                        p.target == Target.ARM and p.mode == 16 and key == (0, 0)
                        and {other, mnemonic} == {"lsls", "movs"}
                    ), (name, hx, key, other, mnemonic)
                names[code].add(mnemonic)
            if row[0] == "shorter" and cpu:
                shorter[hx] = row
            if diagnostics:
                diagnostics.writerow((name, hx, *row))
            yield (hx, *row)

    digest = fingerprint(results())
    mixed = {c: group for c, group in names.items() if len(group) > 1}
    expected_mixed = {}
    if cpu or name in {"x86-16", "x86-32", "x86-64", "x86-knc"}:
        expected_mixed[24803] = {"jecxz", "jrcxz" if p.mode == 64 else "jcxz"}
    elif p.target == Target.ARM and p.mode == 16:
        expected_mixed[0] = {"lsls", "movs"}
    assert mixed == expected_mixed, (name, mixed)
    if p.target == Target.ARM and p.mode == 64:
        assert not counts["shorter"]
        assert not failures
    elif cpu or name in {"x86-16", "x86-32", "x86-64"}:
        # The short UD0 dialect is deliberately absent from the general presets.
        if cpu and cpu.vendor == "AMD" and p.mode == 64:
            # The XED inputs use Intel rel32. Both Ryzen profiles accept a
            # 66h override to rel16. Check the original IFORM as well as length.
            source_branches = {hx for hx, form, _, _ in source if form.endswith("_RELBRd")}
            assert len(shorter) == 88 and shorter.keys() <= source_branches
            kinds = Counter()
            for hx, row in shorter.items():
                raw = bytes.fromhex(hx)
                assert 0x66 in raw[:row[4]] and row[2] == len(raw) - 2, (name, hx, row)
                assert row[5] == "call" or row[5].startswith("j"), (name, hx, row)
                kinds[row[5] if row[5] in {"call", "jmp"} else "jcc"] += 1
            assert kinds == {"call": 4, "jmp": 3, "jcc": 81}, kinds
        else:
            assert not counts["shorter"]
        expected = {"0fff": "TRUNCATED"}
        if p.mode == 64:
            expected["4f0fff"] = "TRUNCATED"
        assert failures == expected
    table.writerow((*spec, len(ids), len(source), len(inputs), counts["available"],
                    counts["unavailable"], counts["shorter"], counts["error"],
                    fingerprint(source), digest, *cpu_spec))
    print(name, len(ids), "forms", len(inputs), "inputs", len(names), "codes",
          len(identities), "code and modifier pairs", dict(counts), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xed-witnesses", type=Path)
    parser.add_argument("--processors", action="store_true",
                        help="check the 27 CPU and mode combinations instead of ISA presets")
    parser.add_argument("--aarchmrs", type=Path)
    parser.add_argument("--llvm23-bin", type=Path)
    parser.add_argument("--details", type=Path, help="write one record per preset and input")
    parser.add_argument("--report", type=Path, help="save a candidate CSV for review")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O to enable all checks")
    if not args.xed_witnesses and not args.aarchmrs:
        parser.error("supply at least one source")
    if bool(args.aarchmrs) != bool(args.llvm23_bin):
        parser.error("use --aarchmrs and --llvm23-bin together")
    if args.processors and (not args.xed_witnesses or args.aarchmrs):
        parser.error("--processors requires just the XED input")
    baseline = BASELINE.with_name("x86-processors.csv") if args.processors else BASELINE
    rows = io.StringIO()
    table = csv.writer(rows, lineterminator="\n")
    columns = ("preset target mode options ext ext_hi ext_2 forms pairs inputs available "
               "unavailable shorter error source_sha256 identity_sha256").split()
    if args.processors:
        columns.extend(["vendor", "flag_selector", "archive"])
    table.writerow(columns)
    selected = set()
    with ExitStack() as stack:
        details = None
        if args.details:
            details = csv.writer(stack.enter_context(args.details.open("x", encoding="utf-8", newline="")),
                                 lineterminator="\n")
            details.writerow("preset input result code_or_error length_or_needed advance "
                             "opcode_offset mnemonic flow available modifiers".split())
        for target, path in [(Target.X86, args.xed_witnesses), (Target.ARM, args.aarchmrs)]:
            if path:
                group = xed(path) if target == Target.X86 else a64(path, args.llvm23_bin)
                selected.add(str(int(target)))
                if args.processors:
                    for mode in sorted(group):
                        processors = x86_processors(mode)
                        assert len(processors) == 9
                        for name, cpu in sorted(processors.items()):
                            assert cpu.name == name and cpu.profile.mode == mode
                            record(f"{name}/{mode}", cpu.profile, group[mode], table, details, cpu)
                    continue
                for name, profile in sorted(presets(target).items()):
                    record(name, profile, group[profile.mode], table, details)
    result = rows.getvalue()
    if args.report:
        with args.report.open("x", newline="", encoding="utf-8") as out:
            out.write(result)
    if not baseline.exists():
        if args.report:
            print("No baseline yet. Review the report before adding the baseline.")
            return
        raise SystemExit("missing baseline")
    lines = baseline.read_text(encoding="utf-8").splitlines(keepends=True)
    expected = lines[:1] + [line for line in lines[1:] if line.split(",")[1] in selected]
    if result.splitlines(keepends=True) != expected:
        sys.stderr.writelines(difflib.unified_diff(expected, result.splitlines(keepends=True),
                                                   "reviewed", "observed"))
        raise SystemExit("native preset identity changed")


if __name__ == "__main__":
    main()
