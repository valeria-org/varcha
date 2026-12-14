"""Separate vector-only controls from frozen compiler output without decoding it."""

import argparse
import csv
from collections import defaultdict
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Map 0F moves, arithmetic, interleave and packed operations represented
# in the compiler inputs. Restrict the controls to known ModRM forms.
OPCODES = {0x10, 0x11, 0x14, 0x28, 0x29, 0x58, 0x59, 0x5C,
           0x6F, 0x70, 0x7F, 0xDB, 0xEB, 0xFD}


def classify(record):
    if record[0] in (0x66, 0xF2, 0xF3):
        at = 1 + (0x40 <= record[1] <= 0x4F)
        if record[at] != 0x0F:
            return None
        kind, at = "sse", at + 1
    elif record[0] == 0xC5:
        kind, at = "vex", 2
    elif record[0] == 0xC4 and record[1] & 31 == 1:
        kind, at = "vex", 3
    elif record[0] == 0x62 and record[1] & 15 == 1:
        kind, at = "evex", 4
    else:
        return None
    if record[at] not in OPCODES:
        return None
    mr = record[at + 1]
    memory = mr < 0xC0
    return kind + ("-mem" if memory else "-reg"), memory and mr & 7 == 4


def split(corpus, output):
    with (HERE.parents[1] / "zydis/streams.csv").open(newline="", encoding="utf-8") as file:
        hashes = {row["stream"]: row for row in csv.DictReader(file)}
    groups = defaultdict(list)
    sibs = defaultdict(int)
    for name in ("sse", "avx", "evex"):
        source = (corpus / f"{name}.bin").read_bytes()
        widths = (corpus / f"{name}.widths").read_bytes()
        if (sha256(source).hexdigest() != hashes[name]["sha256"]
                or sha256(widths).hexdigest() != hashes[name]["widths_sha256"]
                or sum(widths) != len(source)):
            raise ValueError(f"{name} input does not match the recorded compiler stream")
        at = 0
        for width in widths:
            record = source[at:at + width]
            at += width
            bucket = classify(record)
            if bucket:
                key, sib = bucket
                groups[key].append(record)
                sibs[key] += sib

    output.mkdir(parents=True, exist_ok=False)
    print("stream,bytes,instructions,sib,sha256,widths_sha256")
    for kind in ("sse", "vex", "evex"):
        for suffix in ("reg", "mem"):
            key = kind + "-" + suffix
            records = groups[key]
            if not records:
                raise ValueError(f"empty {key} partition")
            code, widths = b"".join(records), bytes(map(len, records))
            (output / (key + ".bin")).write_bytes(code)
            (output / (key + ".widths")).write_bytes(widths)
            print(key, len(code), len(widths), sibs[key],
                  sha256(code).hexdigest(), sha256(widths).hexdigest(), sep=",")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    split(args.corpus, args.output)
