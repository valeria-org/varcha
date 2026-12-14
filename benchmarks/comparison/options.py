"""Inventory every pinned x86 decoder fixture and optionally verify check_decoder totals."""

import argparse
import csv
import hashlib
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path


REVISION = "eb021de2c9296bd3916fbc0645de1882d766aa33"
DEFAULT = Path(__file__).resolve().parents[3] / "iced/src/UnitTests/Intel/Decoder"
# Hash the pinned file contents with LF line endings, including comments.
SHA256 = {
    "DecoderTest16.txt": "5e6a05de45f1b2025cdcc09d94c258b4f216011d8c784035263e1d5204e00551",
    "DecoderTestMisc16.txt": "f7712d4e1b5c5341cc37ff877ab85f2a7cac992742fe6745fcbc3c534cfe9511",
    "DecoderTest32.txt": "e009319a36c6a1c305123e51e33f1c911f2796f7434270dec9aefae966f8647a",
    "DecoderTestMisc32.txt": "a0336db79a92ab4ad29086ae9ff88edf2225118941f3ddf0eb8ac6c7c248e97b",
    "DecoderTest64.txt": "9cb6d6735366af9ca8c8ba4743ec511841db4e31a1252644e3293416a7042179",
    "DecoderTestMisc64.txt": "c177ee64e82d33a4c2ff212b3f378660d3baffc4945446a21d036dd25f1944a6",
}
# Total, expected instruction, expected error.
COUNTS = {
    16: (20311, 19614, 697),
    32: (20313, 19615, 698),
    64: (39146, 36798, 2348),
}
HISTORICAL = {"Xbts", "Umov", "Jmpe", "Cmpxchg486A", "Udbg", "Loadall286",
              "Loadall386", "Pcommit", "ALTINST", "Cl1invmb"}
SEMANTICS = {"ForceReservedNop", "NoPause", "NoWbnoinvd", "NoLahfSahf64"}
KNOWN = HISTORICAL | SEMANTICS | {
    "AMD", "NoInvalidCheck", "NoMPFX_0FBC", "NoMPFX_0FBD", "OldFpu", "MovTr", "MPX", "KNC",
    "Cyrix", "Cyrix_SMINT_0F7E", "Cyrix_DMI",
}


def family(options, raw):
    """Keep mixed NoInvalidCheck cases in the selected dialect."""
    unknown = set(options) - KNOWN
    if unknown:
        raise ValueError(f"unrecognized decoder options {sorted(unknown)}")
    if not options:
        return "Default"
    if any(name.startswith("Cyrix") for name in options):
        return "Cyrix 3DNow!" if raw.startswith("0f0f") else "Cyrix"
    if HISTORICAL.intersection(options):
        return "Historical"
    if SEMANTICS.intersection(options):
        return "Semantics"
    if options[0].startswith("NoMPFX"):
        return "NoMPFX"
    return options[0]


@dataclass(frozen=True)
class Row:
    source: str
    mode: int
    raw: str
    fields: tuple
    options: tuple
    group: str
    code: str
    error: str


def inventory(directory):
    rows = []
    tally = Counter()
    knc_pairs = (Counter(), Counter())
    for name, digest in SHA256.items():
        path = directory / name
        data = path.read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"{path} differs from valeria-org/iced at {REVISION}")
        mode = int(path.stem[-2:])
        for n, line in enumerate(data.decode("utf-8").splitlines(), 1):
            if line.startswith("#") or not line.strip():
                continue
            raw, code, _, _, attrs = (part.strip() for part in line.split(","))
            raw = bytes.fromhex(raw).hex()
            fields = attrs.split()
            tokens = tuple(s[7:] for s in fields if s.startswith("decopt="))
            # iced ORs repeated fields and semicolon lists. Keep the fixture order.
            options = tuple(opt for token in tokens for opt in token.split(";"))
            valid = code != "INVALID"
            tally[mode, valid] += 1
            error = ""
            if not valid:
                error = next((s[4:] for s in fields if s.startswith("err=")), "InvalidInstruction")
                code = next(s[5:] for s in fields if s.startswith("code="))
            if "KNC" in options:
                if not valid:
                    knc_pairs[0][raw, code] += 1
                elif "NoInvalidCheck" in options:
                    knc_pairs[1][raw, code] += 1
            rows.append(Row(f"{name}:{n}", mode, raw, tokens, options,
                            family(options, raw), code, error))
    for mode, expected in COUNTS.items():
        counts = (tally[mode, True], tally[mode, False])
        if (sum(counts), *counts) != expected:
            raise ValueError(f"{mode}-bit fixture totals changed {counts}")
    if knc_pairs[0] != knc_pairs[1] or len(knc_pairs[0]) != 1414:
        raise ValueError("KNC negative/relaxed pairs differ")
    return rows


LEDGER = Path(__file__).resolve().parents[2] / "backends/x86/DIFFERENCES.psv"


def ledger():
    """Reviewed iced categories from the single x86 difference ledger."""
    rows = {}
    with LEDGER.open(encoding="utf-8") as f:
        for row in csv.DictReader(f, delimiter="|"):
            if row["source"] == "iced-decoder":
                counts = list(map(int, row["counts"].split("/")))
                rows[row["id"]] = (row["kind"], dict(zip((16, 32, 64), counts)))
    return rows


def compare_checker(text, rows):
    """Check all per-mode partitions against a supplied check_decoder run."""
    reviewed = ledger()
    # These differences are outside the valid_* and invalid_* partitions.
    vendor = {int(m): int(n) for m, n in re.findall(
        r"^(16|32|64): Zhaoxin SM2 differences=(\d+)", text, re.MULTILINE)}
    mpx = {int(m): int(n) for m, n in re.findall(
        r"^(16|32|64): MPX Rows .*rex_differences: (\d+)", text, re.MULTILINE)}
    if vendor != reviewed["iced-zhaoxin-sm2"][1] or mpx != reviewed["iced-mpx-reserved-bnd"][1]:
        raise ValueError(f"unexpected separate SM2 or MPX counts {vendor} {mpx}")
    printed = {m[0]: tuple(map(int, m[1:])) for m in re.findall(
        r"^ledger iced-decoder (\S+) \[(\d+), (\d+), (\d+)\]", text, re.MULTILINE)}
    if printed != {k: tuple(v[1].values()) for k, v in reviewed.items()}:
        raise ValueError(f"check_decoder categories differ from {LEDGER.name}: {printed}")
    relaxed = {int(m): (int(n), int(u)) for m, n, u in re.findall(
        r"^(16|32|64): NoInvalidCheck matched=(\d+) unavailable=(\d+)", text, re.MULTILINE)}
    for mode in COUNTS:
        part = [r for r in rows if r.mode == mode and "NoInvalidCheck" in r.options and not r.error]
        # Reserved MPX fields are reported separately. The four TR3
        # transfers with MovTr;NoInvalidCheck remain available.
        matched = len(part) - mpx[mode]
        unavailable = matched - sum("MovTr" in r.options for r in part)
        if relaxed.get(mode) != (matched, unavailable):
            raise ValueError(f"unexpected NoInvalidCheck subset in {mode}-bit output")
    found = set()
    for line in text.splitlines():
        match = re.match(r"^(16|32|64): total=", line)
        if not match:
            continue
        mode = int(match[1])
        values = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)}
        total, valid, invalid = COUNTS[mode]
        # Sum only disjoint headline counters. Subsets such as structural
        # matches can be printed separately without double counting.
        positive = ("valid_match", "valid_mismatch", "valid_iced_rc_difference",
                    "valid_unsupported", "valid_rejected")
        negative = ("invalid_match", "invalid_unsupported", "invalid_wrong_error", "invalid_accepted")
        if not set(positive + negative).issubset(values):
            raise ValueError(f"incomplete checker output {line}")
        actual = (values.get("total"), values.get("skipped_options"),
                  sum(values[k] for k in positive) + mpx[mode],
                  sum(values[k] for k in negative) + vendor[mode])
        if mode in found or actual != (total, 0, valid, invalid):
            raise ValueError(f"unexpected checker totals {line}")
        if any(values[k] for k in ("valid_unsupported", "valid_rejected", "valid_mismatch",
                                   "invalid_unsupported", "invalid_accepted")):
            raise ValueError(f"unexpected checker discrepancy in {line}")
        errors = sum(c[mode] for kind, c in reviewed.values() if kind == "error-class")
        if (values["valid_iced_rc_difference"], values["invalid_wrong_error"]) != (
                reviewed["iced-exact-conversion-rounding"][1][mode], errors):
            raise ValueError(f"known difference counts changed in {line}")
        found.add(mode)
    if found != set(COUNTS):
        raise ValueError("missing check_decoder per-mode output")


def verify(rows):
    relaxed = [r for r in rows if "NoInvalidCheck" in r.options]
    if (len(relaxed), sum(bool(r.error) for r in relaxed)) != (2799, 75):
        raise ValueError("unexpected NoInvalidCheck partition")
    if sum(len(r.fields) > 1 for r in rows) != 1500:
        raise ValueError("unexpected repeated decopt= field count")
    if sum(any(";" in token for token in r.fields) for r in rows) != 62:
        raise ValueError("unexpected semicolon list count")
    if {opt for r in rows for opt in r.options} != KNOWN:
        raise ValueError("unexpected set of decoder options")


def report(rows):
    total, valid, invalid = map(sum, zip(*COUNTS.values()))
    with_options = [r for r in rows if r.options]
    base = {r.code for r in rows if not r.error and not r.options}
    print(f"iced {REVISION}, {total} rows")
    print(f"{valid} expected instructions, {invalid} expected errors. No option exclusions.")
    print(f"{len(with_options)} rows request options. {len(KNOWN)} distinct option names.")
    print("Codes and Shared count positive iced Code names and their overlap with default positives.")
    for data, group_by in ((rows, lambda r: r.group), (with_options, lambda r: "+".join(r.options))):
        groups = defaultdict(list)
        for row in data:
            groups[group_by(row)].append(row)
        headings = ("16", "32", "64", "Total", "Valid", "Error", "Codes", "Shared")
        print(f"\n{len(groups):2} groups" + " " * 22 + "".join(f"{h:>7}" for h in headings))
        for label, part in [*sorted(groups.items()), ("Total", data)]:
            modes = Counter(r.mode for r in part)
            valid = [r.code for r in part if not r.error]
            codes = set(valid)
            values = [modes[m] for m in COUNTS] + [len(part), len(valid), len(part) - len(valid),
                                                   len(codes), len(codes & base)]
            print(f"{label:<31}" + "".join(f"{n:7}" for n in values))
    print(f"\n{len({(r.mode, r.raw) for r in rows})} distinct (mode, bytes) pairs.")
    print("1500 rows repeat decopt=, 62 use semicolon lists. 2799 rows include NoInvalidCheck.")
    print("Expected errors", dict(Counter(r.error for r in rows if r.error)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoder", nargs="?", type=Path, default=DEFAULT,
                        help="iced src/UnitTests/Intel/Decoder directory")
    parser.add_argument("--checker", help="compare saved check_decoder output, or - for stdin")
    parser.add_argument("--rows", action="store_true", help="emit the full inventory as TSV")
    args = parser.parse_args()
    try:
        rows = inventory(args.decoder)
        verify(rows)
        if args.checker:
            text = (sys.stdin.read() if args.checker == "-" else
                    Path(args.checker).read_text(encoding="utf-8-sig"))
            compare_checker(text, rows)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.rows:
        out = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
        out.writerow(("source", "mode", "input", "first", "options", "group", "expected", "code"))
        for r in rows:
            out.writerow((r.source, r.mode, r.raw, r.fields[0] if r.fields else "", "+".join(r.options), r.group,
                          r.error or "valid", r.code))
    else:
        report(rows)


if __name__ == "__main__":
    main()
