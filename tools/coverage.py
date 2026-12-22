"""Check the evidence ledgers. This never generates product data."""
import argparse
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIELDS = "revision profile family form units".split()
DIMENSIONS = "defined decode effects observations print encode assemble relocate bindings portability".split()
STATUSES = {
    "?": "unexamined", "G": "documented gap", "I": "implemented",
    "V": "independently verified", "D": "disputed", "-": "inapplicable with rationale",
}


def read_ledger(path):
    backend = ROOT / "backends" / path.stem
    with path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="|", strict=True)
        if reader.fieldnames != FIELDS + DIMENSIONS + ["evidence", "scope"]:
            raise ValueError(f"{path} has an unexpected schema")
        seen = set()
        for row in reader:
            location = f"{path.name} line {reader.line_num}"
            if None in row or not all(row.values()):
                raise ValueError(f"{location} missing or extra fields")
            for key in DIMENSIONS:
                if row[key] not in STATUSES:
                    raise ValueError(f"{location} invalid {key}")
                if row[key] == "V" and row["units"] == "?":
                    raise ValueError(f"{location} needs a scoped denominator")
                if row[key] == "-" and "N/A" not in row["scope"]:
                    raise ValueError(f"{location} needs an N/A rationale")
            if row["units"] != "?" and int(row["units"]) <= 0:
                raise ValueError(f"{location} invalid denominator")
            for source in row["evidence"].split():
                evidence = (backend / source).resolve()
                if not evidence.is_relative_to(ROOT) or not evidence.is_file():
                    raise ValueError(f"{location} missing evidence {source}")
            entry = dict(row, backend=path.stem)
            key = tuple(entry[field] for field in FIELDS[:-1])
            if key in seen:
                raise ValueError(f"{location} duplicates {key}")
            seen.add(key)
            yield entry
        if not seen:
            raise ValueError(f"{path} empty ledger")


def inventory():
    directory = ROOT / "coverage"
    return [entry for name in ("arm", "x86", "mips", "power", "cil", "evm", "lua", "cpython", "wasm", "riscv")
            for entry in read_ledger(directory / f"{name}.psv")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print all scoped rows")
    parser.add_argument("--backend")
    args = parser.parse_args()
    rows = [r for r in inventory() if args.backend in (None, r["backend"])]
    if not rows:
        raise SystemExit("Unknown backend")
    if args.json:
        print(json.dumps({"statuses": STATUSES, "rows": rows}, indent=2))
    else:
        print("Verified units within each row. Overlapping rows must not be added.")
        for row in rows:
            verified = [d for d in DIMENSIONS if row[d] == "V"]
            total = row["units"]
            count = f"{total}/{total}" if verified else f"0/{total}"
            print(row["backend"], row["profile"], row["family"], row["form"],
                  count, " ".join(verified) or "(no fully verified column)")
        print(f"Checked {len(rows)} profile and family rows")


if __name__ == "__main__":
    main()
