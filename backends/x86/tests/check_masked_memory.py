"""Static mask-dependent data checks. Run with the matching Varcha SDK.

Expected access directions and widths come from the pinned iced InstructionInfo
and XED witness files. The mapping from writemask position to memory data
follows Intel SDM and Xeon Phi operations in USAGE.md and KNC.md.
Never executes input bytes.
"""
from collections import Counter
from dataclasses import replace
import csv
from pathlib import Path
import re
import sys

import varcha as v


PROFILES = {m: v.Profile.named(v.Target.X86, f"x86-{m}") for m in (16, 32, 64)}
VECTOR = {"x": 128, "y": 256, "z": 512}
ALL = (1 << 64) - 1
CASES = [0, ALL, 1 << 63, 0x8421428184244142, 0x8000000000000001]


def expect(name, vl, width, elem, broadcast, index, mask):
    """Union the memory data for each selected output position."""
    selected = [k for k in range(64) if mask & (1 << k)]
    if index:
        return sum(1 << k for k in selected if k < vl // max(elem, index))
    if "compress" in name or "expand" in name:
        offset = 0
        for k in selected:
            if k < width // elem:
                offset += 1
        return (1 << offset) - 1
    if name.startswith(("vp4dp", "v4f")):
        selected = [k for k in selected if k < (1 if name.endswith("ss") else 16)]
        return 15 if selected else 0
    matrix = "gf2p8affine" in name
    # The low VL/32 bits of VCVTNE2PS2BF16 select its memory source.
    if matrix:
        length = vl // 8
    elif broadcast or "broadcast" in name:
        length = vl // elem
    else:
        length = width // elem
    active = 0
    for bit in selected:
        if bit < length:
            source = bit // 8 if matrix else bit
            active |= 1 << (source % (width // elem))
    return active


def verify(mode, raw, name, write, vl, width, elem, broadcast, index, masks):
    ins = v.decode(PROFILES[mode], raw)
    assert ins.available and ins.bytes == raw and ins.mnemonic == name, (mode, raw.hex(), name)
    event, = (m for m in ins.x86_usage().uses if m.location.kind == v.Kind.MEM)
    assert event.location.value.width == width and event.vsib_bits == index, (raw.hex(), event, width)
    assert event.access == (v.X86Access.CONDITIONAL_WRITE if write else v.X86Access.CONDITIONAL_READ)
    for mask in masks:
        want = expect(name, vl, width, elem, broadcast, index, mask)
        actual = ins.x86_masked_memory_use(mask)
        assert actual == (event, elem, want), (name, raw.hex(), elem, hex(mask), hex(want), actual)


KNC = v.Profile.named(v.Target.X86, "x86-knc")


def mvex_expected(name, raw, width, elem, mask):
    """Intel 327364-001, ch. 6. Build a set of contributing element numbers."""
    double = (name != "vpcmpd" and name.endswith(("pd", "64", "i64x4", "f64x4"))
              or name.endswith("q") and not name.endswith(("ps2dq", "ps2udq"))
              or name in ("vbroadcastsd", "vcvtpd2ps"))
    selected = [j for j in range(8 if double else 16) if mask & (1 << j)]
    context = {}
    kind = "direct"
    source = set()
    if name.startswith(("vloadunpack", "vpackstore")):
        kind = "stream"
        origin = 64 - 2 * elem // 8
        context["stream_origin"] = origin
        high = name.startswith(("vloadunpackh", "vpackstoreh"))
        for j in range(len(selected)):
            if (origin + j * elem // 8 >= 64) == high:
                source.add(j)
    elif "gather" in name or "scatter" in name:
        # A permitted observation, not an assumption about the scheduling.
        kind = "indexed"
        context["remaining_mask"] = sum(1 << j for j in selected[1::2])
        source.update(selected[::2])
    else:
        if name == "vpermd":
            kind = "indices"
            context["permute_indices"] = [15 - j for j in range(16)]
        choices = [(raw[-1] >> shift) & 3 for shift in (0, 2, 4, 6)]
        for j in selected:
            group, slot = divmod(j, 4)
            if name == "valignd":
                k = j + (raw[-1] & 15)
                if k < 16:
                    source.add(k)
            elif name == "vpermd":
                source.add(15 - j)
            elif name == "vpshufd":
                source.add(group * 4 + choices[slot])
            elif name == "vpermf32x4":
                source.add(choices[group] * 4 + slot)
            elif name in ("vfmadd233ps", "vpmadd233d"):
                base = (4 * group) % (width // elem)
                source.update((base, base + 1))
            else:
                source.add(j % (width // elem))
    return kind, context, sum(1 << j for j in source)


def reject(call, status):
    try:
        call()
    except v.VarchaError as error:
        assert error.status == status, error
    else:
        raise AssertionError(f"expected {status}")


def mvex_check(ins, raw, name, write, size, masks):
    width, elem = size
    event, = (m for m in ins.x86_usage().uses if m.location.kind == v.Kind.MEM)
    assert event.location.value.width == width and ins.mnemonic == name
    assert event.access == (v.X86Access.CONDITIONAL_WRITE if write else v.X86Access.CONDITIONAL_READ)
    for mask in masks:
        kind, context, want = mvex_expected(name, raw, width, elem, mask)
        actual = ins.x86_masked_memory_use(mask, **context)
        assert actual == (event, elem, want), (name, raw.hex(), elem, hex(mask), hex(want), actual)
    assert event.vsib_bits == (32 if kind == "indexed" else 0)
    if context:
        reject(lambda: ins.x86_masked_memory_use(ALL), v.Status.CONTEXT)
    return kind


def mvex_decoder(root, sizes):
    """Apply an explicit mask to all documented MVEX data memory witnesses."""
    rows = Counter()
    forms = set()
    original_masks = 0
    for file in ("DecoderTest64.txt", "DecoderTestMisc64.txt"):
        for line in (root / file).read_text().splitlines():
            if "MVEX_" not in line or line.startswith("#"):
                continue
            raw, form, name, _, attrs = map(str.strip, line.split(","))
            if not form.startswith("MVEX_") or "NoInvalidCheck" in attrs or "=m;" not in attrs:
                continue
            data, name = bytes.fromhex(raw), name.lower()
            ins = v.decode(KNC, data)
            assert ins.available and ins.bytes == data
            if name == "undoc" or "pf" in name or name.startswith(("vprefetch", "clevict")):
                reject(lambda: ins.x86_masked_memory_use(ALL), v.Status.UNSUPPORTED)
                rows["excluded"] += 1
                continue
            mem = re.search(r"op(\d)=m;[^ ]+;(\w+)", attrs)
            k, options = v.x86_knc_info(ins)
            original_masks += int(re.search(r"(?:^| )k[1-7](?: |$)", attrs) is not None)
            # Some decoder fixtures have no k-register. Keep the form and
            # memory conversion, explicitly selecting k3 for the typed check.
            built = k.build(*ins.operands, options=replace(options, mask=3))
            decoded = v.decode(KNC, built.encode())
            for value in (built, decoded):
                kind = mvex_check(value, data, name, mem[1] == "0", sizes[mem[2]], CASES)
            rows[kind] += 1
            forms.add(form)
    assert rows == {"direct": 1352, "stream": 104, "indexed": 52, "indices": 2, "excluded": 646}, rows
    assert len(forms) == 157 and original_masks == 197
    print(f"iced MVEX decoder: 1510 typed and re-decoded witnesses, {len(forms)} forms, 646 controls")


def iced(root):
    sizes = {}
    for line in (root / "MemorySizeInfo.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            key, size, element, *_ = map(str.strip, line.split(","))
            sizes[key] = int(size) * 8, int(element) * 8
    masks = [0, ALL, CASES[3], CASES[4]] + [1 << n for n in range(64)]
    rows = Counter()
    phi = Counter()
    for mode in PROFILES:
        for line in (root / f"InstructionInfoTest_{mode}.txt").read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            raw, form, encoding, _, attrs = map(str.strip, line.split(","))
            mem = re.search(r"(?:^| )([rw])m=(\S+);(\w+)", attrs)
            if not mem:
                continue
            if encoding == "MVEX":
                # A nonzero MVEX.aaa selects a writemask. An explicit carry
                # register can be present without one, so testing k reads alone
                # would include six additional rows.
                data = bytes.fromhex(raw)
                if data[3] & 7 and re.search(r"(?:^| )(?:r|rw)=k[1-7]\b", attrs):
                    ins = v.decode(KNC, data)
                    assert ins.available and ins.bytes == data
                    kind = mvex_check(ins, data, form.split("_")[1].lower(), mem[1] == "w",
                                      sizes[mem[3]], masks)
                    phi[kind] += 1
                continue
            if encoding == "EVEX":
                if not re.search(r"(?:^| )(?:r|rw)=k[1-7]\b", attrs):
                    continue
            elif encoding not in ("Legacy", "VEX") or not re.match(
                    r"(?:VEX_V)?(?:Maskmov|maskmov|pmaskmov|p?gather)", form):
                continue
            name = form.split("_")[int(encoding != "Legacy")].lower()
            width, elem = sizes[mem[3]]
            if name in ("maskmovq", "maskmovdqu", "vmaskmovdqu"):
                elem = 8  # iced represents these packed bytes as one integer
            if name.startswith(("vp4dp", "vpdp")):
                elem = 32  # dot products group input bytes or words by dword
            if name.startswith("vgf2p8affine"):
                elem = 64  # one 8 x 8 matrix
            index = 0
            if "gather" in name:
                index = int(re.search(r"vm(32|64)", form)[1])
            vl = max((VECTOR[c] for c in re.findall(r"(?:_|vm(?:32|64))([xyz])", form)),
                     default=width)
            verify(mode, bytes.fromhex(raw), name, mem[1] == "w", vl, width, elem,
                   mem[3].startswith("Broadcast"), index, masks)
            rows[mode, encoding] += 1
    assert rows == {(16, "Legacy"): 4, (16, "VEX"): 2, (32, "Legacy"): 4, (32, "VEX"): 2,
                    (64, "Legacy"): 4, (64, "VEX"): 34, (64, "EVEX"): 244}, rows
    assert phi == {"direct": 86, "stream": 16, "indexed": 4, "indices": 1}, phi
    total = sum(rows.values()) + sum(phi.values())
    print(f"iced: {total} rows, {total * len(masks)} mask checks including 107 MVEX")
    return sizes


# Select a known inventory by Intel form names, independently of Varcha.
CLASSES = re.compile(
    r"v(?:p?(?:gather|scatter)(?:d|q)(?:d|q|ps|pd)|maskmovp[sd]|pmaskmov[dq]|"
    r"mov(?:[au]p[sd]|s[sdh]|dqu(?:8|16|32|64)|dqa(?:32|64))|"
    r"(?:add|sub|mul|div|max|min|sqrt)p[sdh]|(?:fixupimm|range)p[sd]|"
    r"p(?:sh[lr]dv?[wdq]|opcnt[bwdq]|dp(?:busd|wssd)s?|shufbitqmb)|"
    r"(?:p?broadcast)(?:[bwdq]|s[sd]|[if](?:32|64)x[248])|"
    r"(?:expand|compress)p[sd]|p(?:expand|compress)[bwdq]|"
    r"gf2p8(?:mulb|affine(?:inv)?qb)|4fn?madd(?:ps|ss)|p4dpwssds?|"
    r"dpbf16ps|cvtne2ps2bf16|fc?m(?:add|ul)cph)")


def xed(path):
    sizes = {"byte": 8, "word": 16, "dword": 32, "qword": 64,
             "xmmword": 128, "ymmword": 256, "zmmword": 512}
    counts = Counter()
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file, delimiter="\t"):
            form, text = row["iform"], row["intel"].lower()
            name = form.split("_")[0].lower()
            if "MEM" not in form or row["profile"] != "default" or row["strict"] != "available":
                continue
            if not CLASSES.fullmatch(name):
                continue
            if "MASKmsk" in form:
                if not re.search(r"{k[1-7]}|, k[1-7](?:,|$)", text):
                    continue
            elif "gather" not in name and "maskmov" not in name:
                continue
            first = form.split("_")[1].startswith("MEM")
            data = re.search(r"_MEM([^_]+)", form)[1]
            if data in ("dq", "qq"):
                elem = 32 if name.endswith(("ps", "d")) and name != "vmaskmovpd" else 64
            elif data in ("d", "q"):
                elem = 32 if data == "d" else 64
            elif data == "2f16":
                elem = 32
            else:
                elem = int(re.fullmatch(r"[iuf](8|16|32|64)", data)[1])
            width = sizes[re.search(r"(\w+) ptr \[", text)[1]]
            explicit_vl = re.search(r"_VL(\d+)", form)
            vl = int(explicit_vl[1]) if explicit_vl else max(
                VECTOR[c] for c in re.findall(r"_([xyz])mm", form.lower()))
            vsib = re.search(r"(?:gather|scatter)([dq])", name)
            index = (32 if vsib[1] == "d" else 64) if vsib else 0
            mode = int(row["mode"])
            verify(mode, bytes.fromhex(row["input"]), name, first, vl, width, elem, "{1to" in text,
                   index, CASES)
            counts[mode, form] += 1
    print("XED:", sum(counts.values()), "witnesses,", len(counts), "mode/form pairs,",
          len({f for m, f in counts}), "forms,", len({f.split('_')[0] for m, f in counts}), "classes")
    modes = {m: sum(n for (mode, _), n in counts.items() if mode == m) for m in PROFILES}
    scatter = sum(n for (_, f), n in counts.items() if f.startswith("VPSCATTERDD_"))
    assert modes == {16: 2438, 32: 2477, 64: 13322}, modes
    assert len(counts) == 1161 and len({f for m, f in counts}) == 387
    assert len({f.split("_")[0] for m, f in counts}) == 122 and scatter == 15073
    print(modes, "VPSCATTERDD:", scatter)


if __name__ == "__main__":
    geometry = iced(Path(sys.argv[1]))
    if len(sys.argv) > 2:
        xed(Path(sys.argv[2]))
    if len(sys.argv) > 3:
        mvex_decoder(Path(sys.argv[3]), geometry)
