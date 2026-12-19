"""Run tools/check_xed_inventory.py with the LLVM-derived inputs taken from a recorded inputs.tsv.

Every non-LLVM input is re-read from the pinned trees (iced, XED ZIP, GNU gas)
with the checker's own readers and fingerprints. Inputs whose recorded first
source is an LLVM MC fixture are taken from the recorded report. The checker's
POOL_SHA then verifies that the combined pool equals the pinned one. Nothing
else in the checker is changed.
Usage: python -I -B THIS TOOLS_DIR RECORDED_INPUTS_TSV -- checker arguments
"""
import csv
import sys
from pathlib import Path

tools = Path(sys.argv[1]).resolve()
recorded = Path(sys.argv[2])
argv = sys.argv[sys.argv.index("--") + 1:]
sys.path.insert(0, str(tools))
import check_xed_inventory as inv  # noqa: E402
sys.path.pop(0)

original_examples = inv.examples
LLVM_MISSING = Path("/nonexistent/llvm/test/MC/X86")


def early(args):
    """iced, XED APX stream, APX literals and XED examples, stopping at LLVM."""
    out = []
    gen = original_examples(args)
    try:
        for item in gen:
            out.append(item)
    except FileNotFoundError as error:
        if not str(error).startswith(f"[Errno 2] No such file or directory: '{LLVM_MISSING}"):
            raise
    return out


def late(args):
    """GNU and literal part of check_avx_census.examples, then pinned like the original."""
    avx = inv.avx
    names = ("avx10_3-int4-fp4", "avx10_3-cvt-bf16", "avx10_3-vpinterleave",
             "avx10-vpmldsabflydq")
    paths = [f"{p}{stem}-intel.d" for p in ("", "x86-64-") for stem in names]
    files = {n: (args.binutils / n).read_bytes() for n in paths}
    out = []
    for name, text in avx.pinned(files, avx.GNU_SHA).items():
        for line, value in enumerate(text.splitlines(), 1):
            if "]*62 " in value:
                raw, _asm = value.split("[ \t]*")[-2:]
                out.append((bytes.fromhex(raw), f"{name}:{line}"))
    for hx in avx.EXTRA:
        out.append((bytes.fromhex(hx), "literal/" + hx))
    return out


def examples(args):
    first = early(args)
    after = late(args) + list(inv.extras(args))
    seen_early = {}
    for data, source in first:
        seen_early.setdefault(data.hex(), source)
    seen_late = {}
    for data, source in after:
        seen_late.setdefault(data.hex(), source)
    llvm = []
    with recorded.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            h, source = row["input"], row["first_source"]
            if h in seen_early:
                inv.require(seen_early[h] == source, ("early label", h, source, seen_early[h]))
            elif seen_late.get(h) != source:
                inv.require(source.split(":")[0].endswith((".s", ".txt")), ("LLVM label", h, source))
                llvm.append((bytes.fromhex(h), source))
    print(f"substituted {len(llvm)} LLVM-first inputs from {recorded}; "
          f"{len(seen_early)} early and {len(seen_late)} late inputs read from the pinned trees", flush=True)
    yield from first
    yield from llvm
    # extras() is chained by the checker itself after examples().
    yield from late(args)


inv.examples = examples
sys.argv = [str(tools / "check_xed_inventory.py"), *argv, "--llvm", str(LLVM_MISSING)]
inv.main()
