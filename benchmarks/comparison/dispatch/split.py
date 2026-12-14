"""Extract LOCK and 0F 1F controls at existing compiler boundaries."""

from argparse import ArgumentParser
import csv
from hashlib import sha256
from pathlib import Path


HERE = Path(__file__).resolve().parent


def split(corpus, output):
    with (HERE.parents[1] / "zydis/streams.csv").open(newline="", encoding="utf-8") as file:
        frozen = {row["stream"]: row for row in csv.DictReader(file)}
    groups = {"lock": [], "alignment": []}
    for name in ("sse", "avx", "evex", "backend", "cpp", "holdout", "mixed"):
        code = (corpus / f"{name}.bin").read_bytes()
        widths = (corpus / f"{name}.widths").read_bytes()
        if (sha256(code).hexdigest() != frozen[name]["sha256"]
                or sha256(widths).hexdigest() != frozen[name]["widths_sha256"]
                or sum(widths) != len(code)):
            raise ValueError(f"{name} input does not match the recorded compiler stream")
        offset = 0
        for width in widths:
            record = code[offset:offset + width]
            offset += width
            if record[0] == 0xf0:
                groups["lock"].append(record)
            elif record.lstrip(b"\x66").removeprefix(b"\x2e").startswith(b"\x0f\x1f"):
                groups["alignment"].append(record)
    output.mkdir(parents=True, exist_ok=False)
    print("stream,bytes,instructions,sha256,widths_sha256")
    for name, records in groups.items():
        data, widths = b"".join(records), bytes(map(len, records))
        if not data:
            raise ValueError(f"missing {name} control")
        (output / f"{name}.bin").write_bytes(data)
        (output / f"{name}.widths").write_bytes(widths)
        print(name, len(data), len(widths), sha256(data).hexdigest(),
              sha256(widths).hexdigest(), sep=",")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    split(args.corpus, args.output)
