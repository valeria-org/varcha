"""Audit typed vector selection for every XED inventory witness.

Run with an installed Varcha wheel. See backends/x86/VECTOR-SELECT.md.
All input and output bytes are data only. No sample is executed.
"""
from argparse import ArgumentParser
from collections import Counter
import csv
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import sys
from time import perf_counter, process_time

import varcha as v

# Also work in isolated Python mode with an installed wheel.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_xed_inventory as inventory
from check_xed_inventory import IP, RESERVED_SAE_WITNESSES, check_reserved_sae, logical, require

sys.path.pop(0)


def witnesses(path):
    # Same stable fields as check_xed_inventory, excluding display text,
    # physical fixture locations and implementation-specific numeric IDs.
    keys = "mode slot iform input chip profile result name canonical strict xed_check".split()
    digest = sha256()
    previous = None
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file, delimiter="\t"):
            key = int(row["mode"]), int(row["slot"]), row["input"]
            require(previous is None or previous < key, ("witness ordering", key))
            previous = key
            digest.update(("\t".join(row[k] for k in keys) + "\n").encode())
            yield row
    require(digest.hexdigest() == inventory.RESULT_SHA,
            ("XED observations changed", digest.hexdigest()))


def select(item, entry, catalog, canonical_size):
    options = v.VectorOptions.of(item)
    require(options is not None, "missing vector constraints")
    require((entry.prefix, entry.bits) == (options.prefix, options.bits), "source constraints")

    def build(request):
        return v.x86_select_vector(item.mnemonic, *item.operands, profile=item.profile,
                                   options=request)

    forced = build(options)
    require(catalog[forced.code].prefix == entry.prefix, "changed forced prefix")
    auto = replace(options, prefix=v.VectorPrefix.AUTO, bits=0)
    width_required = False
    try:
        chosen = build(auto)
    except v.VarchaError as error:
        if error.status != v.Status.CONTEXT:
            raise
        width_required = True
        chosen = build(replace(auto, bits=entry.bits))

    expected = tuple(map(logical, item.operands))

    def checked_size(candidate):
        data = candidate.encode(IP)
        fresh = v.decode(item.profile, data, IP)
        require(fresh.available and fresh.len == len(data), "selected instruction boundary")
        require(fresh.code == candidate.code and fresh.mnemonic == item.mnemonic,
                "selected operation")
        require(fresh.effects == item.effects == candidate.effects, "effects")
        require(tuple(map(logical, fresh.operands)) == expected, "logical operands")
        require(catalog[fresh.code].bits == entry.bits, "vector width")
        actual = v.VectorOptions.of(fresh)
        require(actual is not None and actual.evex == options.evex, "EVEX decorators")
        return len(data)

    forced_size = checked_size(forced)
    auto_size = checked_size(chosen)
    require(auto_size <= forced_size <= canonical_size, "selection expanded canonical bytes")
    return width_required, chosen.code != item.code, auto_size < canonical_size


def check(path):
    profile = lru_cache(maxsize=None)(inventory.profile)
    candidates = v.x86_vector_candidates()
    catalog = {c.code: c for c in candidates}
    require(len(catalog) == len(candidates) == 3614, "vector catalog size")
    codes = set()
    reserved = set()
    counts = {m: Counter() for m in inventory.MODES}
    wall, cpu = perf_counter(), process_time()
    for index, row in enumerate(witnesses(path), 1):
        if index % 25000 == 0:
            print(f"Reading witness {index:,} after {perf_counter() - wall:.1f} s", flush=True)
        mode = int(row["mode"])
        count = counts[mode]
        try:
            p, qualifier = profile(mode, row["iform"], row["chip"])
            require(qualifier == row["profile"], "profile")
            data = bytes.fromhex(row["input"])
            item = v.decode(p, data, IP)
            require((item.code, item.mnemonic) == (int(row["code"]), row["name"]), "identity")
            require(item.len == len(data) and item.replay() == data, "exact replay")
            count["replayed"] += 1
            if row["canonical"]:
                canonical = bytes.fromhex(row["canonical"])
                require(item.encode(IP) == canonical, "canonical bytes")
                count["canonical"] += 1
            elif (mode, row["iform"], row["input"]) in RESERVED_SAE_WITNESSES:
                # Reviewed reserved-bf16-sae record (AVX-CENSUS.md): a catalog
                # form whose EVEX.b register bytes have no canonical encoding.
                require(item.code in catalog, "reserved-bf16-sae form")
                check_reserved_sae(p, data)
                reserved.add((mode, row["iform"], row["input"]))
                count["reserved"] += 1
                continue
            else:
                require(not item.available and item.code not in catalog, "missing canonical form")
                try:
                    item.encode(IP)
                except v.VarchaError as error:
                    require(error.status == v.Status.PROFILE, "unexpected unavailable status")
                else:
                    raise ValueError("unavailable form encoded")
                continue
            if item.code in catalog:
                width, changed, shorter = select(item, catalog[item.code], catalog, len(canonical))
                codes.add(item.code)
                count["selected"] += 1
                count["width"] += width
                count["changed"] += changed
                count["shorter"] += shorter
        except (ValueError, KeyError, v.VarchaError) as error:
            raise ValueError(f"{mode}-bit {row['iform']} {row['input']} -> {error}") from error

    total = sum(counts.values(), Counter())
    require(reserved == RESERVED_SAE_WITNESSES, ("reserved-bf16-sae witnesses", sorted(reserved)))
    # The six reserved records left the canonical and selected counts.
    require(total == Counter(replayed=129862, canonical=129850, selected=93521,
                             width=581, changed=4609, shorter=3359, reserved=6), total)
    require(codes == catalog.keys(), ("untested vector IDs", catalog.keys() - codes))
    print("mode  replayed canonical selected width changed shorter")
    for mode, count in [*counts.items(), ("all", total)]:
        print(f"{mode:>4} {count['replayed']:9} {count['canonical']:9} {count['selected']:8}"
              f" {count['width']:5} {count['changed']:7} {count['shorter']:7}")
    print(f"{len(codes)} distinct vector form IDs checked")
    print(f"{len(reserved)} reserved-bf16-sae witnesses unavailable without a canonical encoding")
    print(f"{perf_counter() - wall:.1f} s elapsed, {process_time() - cpu:.1f} s CPU")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("witnesses", type=Path, help="witnesses.tsv from check_xed_inventory.py")
    check(parser.parse_args().witnesses)
