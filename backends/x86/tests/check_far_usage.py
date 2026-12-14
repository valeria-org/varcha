"""Far and near control-transfer usage on the pinned iced DecoderTest inputs.

Run with an installed matching SDK, as documented in USAGE.md. The decoder
fixtures supply the encodings, widths and mode options. Expected CS accesses
and frames come from the Intel SDM and AMD APM. No input bytes are executed.
"""
from collections import Counter
from dataclasses import replace
from pathlib import Path
import re
import sys

import varcha as v


def expect(code):
    # The fixture distinguishes offset width from transfer width. In
    # particular Call_rel32_64 saves an eight-byte return address.
    if match := re.fullmatch(r"(Call|Jmp)_(m16|ptr16)(16|32|64)", code):
        return match[1], True, int(match[3])
    if match := re.fullmatch(r"(Call|Jmp)_(?:rm|rel(?:8_|32_)?)(16|32|64)", code):
        return match[1], False, int(match[2])
    if match := re.fullmatch(r"(Iret|Retf|Retn)([wdq])(?:_imm16)?", code):
        return match[1], match[1] != "Retn", {"w": 16, "d": 32, "q": 64}[match[2]]
    raise AssertionError(code)


def check(summary, mode, stack, op, far, bits, release):
    cs, ss = v.x86_segment(1), v.x86_segment(2)
    selectors = [u for u in summary.uses if u.role == v.X86Role.IMPLICIT and u.location == cs]
    assert len(selectors) == int(far)
    push = op == "Call"
    if far:
        selector = selectors[0]
        assert selector.access == (v.X86Access.READ_WRITE if push else v.X86Access.WRITE)
        assert selector.slot is None and selector.zero_extends_to is None
    # A legacy protected-mode far jump can switch tasks. Ordinary jumps
    # have a zero stack delta even when that possibility is flagged.
    uncertain = far and (op != "Jmp" or mode != 64)
    assert bool(summary.unknown & v.X86Unknown.STACK) == uncertain
    if op == "Jmp":
        count = 0
    elif op == "Iret":
        count = 5 if mode == 64 else 3
    else:
        count = 2 if far else 1
    stride = bits // 8
    distance = stride * (-count if push else count) + release
    assert summary.stack_delta == distance, (summary.stack_delta, distance)
    slots = [u for u in summary.uses if u.role == v.X86Role.STACK and u.location.kind == v.Kind.MEM]
    assert len(slots) == count
    for j, slot in enumerate(slots):
        mem = slot.location.value
        assert slot.segment == ss.value and slot.address_bits == stack
        assert slot.access == (v.X86Access.WRITE if push else v.X86Access.READ)
        assert mem.base == v.x86_gpr(4, stack).value and mem.width == bits
        assert mem.displacement == stride * (-j - 1 if push else j)


def verify(root):
    counts = Counter()
    options = v.profile_options(v.Target.X86)
    for mode in (16, 32, 64):
        profile = v.Profile.named(v.Target.X86, f"x86-{mode}")
        amd = replace(profile, options=profile.options | options["amd-branches"])
        lines = (root / f"DecoderTest{mode}.txt").read_text(encoding="utf-8-sig").splitlines()
        for line in lines:
            fields = [s.strip() for s in line.split(",", 4)]
            if line.startswith("#") or len(fields) != 5:
                continue
            data, code, name, _, attrs = fields
            if name not in ("Call", "Jmp", "Retf", "Ret", "Iret", "Iretd", "Iretq"):
                continue
            op, far, bits = expect(code)
            release = int(re.search(r"op0=i16;(\S+)", attrs)[1], 0) if code.endswith("_imm16") else 0
            raw = bytes.fromhex(data)
            p = amd if "decopt=AMD" in attrs else profile
            ins = v.decode(p, raw)
            assert ins.available and ins.bytes == raw, (mode, line)
            counts["far" if far else "near"] += 1
            for stack in ((64,) if mode == 64 else (16, 32)):
                summary = ins.x86_usage(stack_bits=stack)
                try:
                    check(summary, mode, stack, op, far, bits, release)
                except AssertionError as error:
                    raise AssertionError((mode, stack, line, summary)) from error
                counts["queries"] += 1
    assert counts == {"far": 70, "near": 252, "queries": 478}, counts
    print(dict(counts))


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
