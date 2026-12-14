"""Compare forbidden REX2 state forms against the pinned XED adapter and installed SDK.

The XED adapter reports only complete decodes. A rejected input confirms no
full-length form, not a length or a specific fault. The layout and #UD rules
are tested separately in state/rex2.rs. Instructions are only input bytes.
"""
import argparse
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import subprocess

import varcha as v


TABLE_SHA = "061036978f8774d1601efb0a58c70af1854ccb1e74cc23e87e02a6387a48646b"
REX2_FORM = 1 << 20
INVALID_ENCODING = 1 << 62


def require(condition, details):
    if not condition:
        raise ValueError(details)


def reference(oracle, data):
    def run(option, text):
        return subprocess.run([oracle, option], text=True, input=text, stdout=subprocess.PIPE,
                              check=True).stdout

    require(sha256(run("--table", "").encode()).hexdigest() == TABLE_SHA, "wrong XED table")
    output = run("ALL", "".join(raw.hex() + "\n" for raw in sorted(data)))
    results = {}
    for line in output.splitlines():
        mode, hx, form, _, _ = line.split("\t")
        if mode == "64":
            require(bytes.fromhex(hx) not in results, line)
            results[bytes.fromhex(hx)] = form
    return results


def reject(status, request, *args):
    try:
        request(*args)
    except v.VarchaError as error:
        if error.status == status:
            return
        raise
    raise ValueError(("unexpected success", request, args))


def inputs():
    # Match the independent address calculations in the Rust test. For
    # each forbidden input, ordinary REX keeps the W form and displacement.
    cases = {}
    controls = {}
    for opcode, group, name in [(0xae, 4, "XSAVE"), (0xae, 5, "XRSTOR"), (0xae, 6, "XSAVEOPT"),
                                (0xc7, 3, "XRSTORS"), (0xc7, 4, "XSAVEC"), (0xc7, 5, "XSAVES")]:
        for rex in range(128, 256):
            form = name + ("64" if rex & 8 else "") + "_MEMmxsave"
            for prefix in (b"", b"\x67"):
                for rm, tail in [(0, ""), (5, "f0ffffff"), (4, "8df0ffffff"),
                                 (0x44, "9480"), (0x84, "6d11223344")]:
                    body = bytes((opcode, group << 3 | rm)) + bytes.fromhex(tail)
                    valid = prefix + bytes((0x40 | (rex & 15), 0x0f)) + body
                    controls[valid] = form
                    cases[prefix + bytes((0xd5, rex)) + body] = valid
    return cases, controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle", type=Path, required=True, help="built tools/xed_inventory.c")
    args = parser.parse_args()
    cases, controls = inputs()
    require((len(cases), len(controls), len(set(controls.values()))) == (7680, 960, 12), "sample set")
    accepted = reference(args.oracle.resolve(strict=True), cases.keys() | controls.keys())
    require(accepted == controls, ("unexpected XED controls", len(accepted),
                                   list(controls.items() ^ accepted.items())[:4]))
    p = v.Profile.named(v.Target.X86, "x86-64")
    flags = v.profile_options(v.Target.X86)
    strict = replace(p, options=p.options | flags["strict-encoding"])
    off = replace(p, options=p.options & ~flags["apx"])
    for raw, valid in cases.items():
        ref = v.decode(strict, valid)
        i = v.decode(p, raw)
        require(ref.available and ref.replay() == valid and
                ref.mnemonic.upper() == accepted[valid].split("_")[0], valid.hex())
        require(not i.available and i.modifiers & INVALID_ENCODING and i.replay() == raw and
                i.mnemonic == ref.mnemonic and i.effects == ref.effects and
                i.code == ref.code | REX2_FORM, raw.hex())
        expected = ref.x86_details()
        require(i.x86_details() == replace(expected, prefix_len=expected.prefix_len + 1), raw.hex())
        require(i.x86_diagnostics().fault == v.X86Fault.INVALID_OPCODE, raw.hex())
        disabled = v.decode(off, raw)
        require(not disabled.available and disabled.replay() == raw and
                disabled.operands == i.operands and disabled.code == i.code, raw.hex())
        reject(v.Status.INVALID, v.decode, strict, raw)
        reject(v.Status.PROFILE, i.encode)
        reject(v.Status.PROFILE, i.exact)
    print("REX2 XSAVE/XRSTOR: 7680 forbidden and 960 legal controls, 12 XED forms")


if __name__ == "__main__":
    main()
