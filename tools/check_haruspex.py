"""Compare scalar hints and 21 LOCK opcode keys with the public Haruspex JSON.

Offline only. No test instruction or external source code is executed. Archive
fields decLength, iclass, cpl and valid describe the recorded analysis only.
See coverage/x86-profiles.md for provenance, scope and interpretation.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

from varcha import Kind, X86CPU, X86Hint, X86Lock, decode, x86_processors


REVISION = "16e9c917bac9a8ab62e2b6d5716a762903f07bf2"
ARCHIVES = {
    "isa-6850k.zip": ("i7-6850K", "6ff2072fc9abef4755eac5630e84633f6b85d73805c3bf33d4195990c5fec5bc"),
    "isa-9750h.zip": ("i7-9750H", "091b9c124d932cd2cfce8ad6c7630a2dacdac6ce48814dd03df2cdfed8d59a01"),
    "isa-9980xe.zip": ("i9-9980XE", "77a4b9eb10e69f649e84a10accf327840f8ee35367d3dce44b2ed81d3e850a35"),
}
# The pinned files are large, flat, single-line JSON arrays. Extract only
# whole objects in this opcode subset. Check the full key set independently.
ROW = re.compile(rb'\{ "opcode": \[(?:240,|(?:(?:102|242|243),)?15,(?:13|2[4-9]|3[01])[,\]])[^{}]*}')
OPCODES = (13, *range(24, 32))
PREFIXES = (b"", b"\x66", b"\xf2", b"\xf3")
# Every archived F0 key ends at the opcode. The filler 90h ModRM selects
# [rax + disp32] and group /2 for the immediate and unary operations.
LOCK_OPS = {
    0x00: "add", 0x01: "add", 0x08: "or", 0x09: "or",
    0x10: "adc", 0x11: "adc", 0x18: "sbb", 0x19: "sbb",
    0x20: "and", 0x21: "and", 0x28: "sub", 0x29: "sub",
    0x30: "xor", 0x31: "xor", 0x80: "adc", 0x81: "adc",
    0x83: "adc", 0x86: "xchg", 0x87: "xchg", 0xf6: "not", 0xf7: "not",
}


def read_archive(path, cpu):
    model, checksum = ARCHIVES[path.name]
    if hashlib.sha256(path.read_bytes()).hexdigest() != checksum:
        raise ValueError(f"{path} differs from Haruspex {REVISION}")
    with ZipFile(path) as archive:
        data = archive.read(path.with_suffix(".json").name)
    if model.encode() not in data[:90] or cpu.name != "intel-" + model.lower():
        raise ValueError(f"{path}: wrong processor for {cpu.name}")
    return data


def read_rows(path, data):
    rows = {}
    for match in ROW.finditer(data):
        row = json.loads(match[0])
        key = bytes(row["opcode"])
        if row["compatMode"] or row["cpl"] != 3 or key in rows:
            raise ValueError(f"{path} has unexpected metadata or duplicate key {key.hex()}")
        rows[key] = row
    expected = {prefix + bytes((15, op)) + tail for prefix in PREFIXES for op in OPCODES
                for tail in [b""] + [bytes([v]) for v in range(256)]}
    expected.update(bytes((0xf0, op)) for op in LOCK_OPS)
    if set(rows) != expected:
        raise ValueError(f"{path}: incomplete or unexpected keys")
    return rows


def check_label(raw, row, instruction, hint):
    """Reconcile the archived decoder vocabulary with the modeled profile."""
    prefix = raw[0] if raw[0] != 15 else None
    offset = int(prefix is not None)
    op, modrm = raw[offset + 1:offset + 3]
    reg = modrm >> 3 & 7
    status = X86Hint.DEFINED
    if op == 13:
        name = ("prefetch", "prefetchw", "prefetchwt1", "prefetchw",
                "prefetch", "prefetch", "prefetch", "prefetch")[reg]
        if modrm >= 192:
            label, status = "NOP", X86Hint.INVALID_OPERAND
        else:
            label = ("PREFETCH_EXCLUSIVE", "PREFETCHW", "PREFETCHWT1", "PREFETCHW",
                     "PREFETCH_RESERVED", "PREFETCH_RESERVED", "PREFETCH_RESERVED",
                     "PREFETCH_RESERVED")[reg]
            if reg >= 3:
                status = X86Hint.RESERVED
    elif op == 24 and modrm < 192 and reg < 4:
        name = ("prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2")[reg]
        label = name.upper()
    else:
        label = "NOP"
        if op == 31 and reg == 0:
            name = "nop"
        elif op == 28 and reg == 0 and modrm < 192 and prefix is None:
            name, status = "cldemote", X86Hint.INACTIVE
        elif op == 24 and reg >= 6 and modrm < 192:
            name, status = ("prefetchit1", "prefetchit0")[reg - 6], X86Hint.INACTIVE
        elif prefix == 0xf3 and op == 30 and 0xc8 <= modrm <= 0xcf:
            name, status = "rdsspd", X86Hint.INACTIVE
        elif prefix == 0xf3 and op == 30 and modrm in (0xfa, 0xfb):
            name = "endbr64" if modrm == 0xfa else "endbr32"
        else:
            name, status = "reservednop", X86Hint.RESERVED
    valid = label != "PREFETCHWT1"
    available = valid and status != X86Hint.INVALID_OPERAND
    expected = (label, valid, name, available, status)
    got = (row["iclass"], row["valid"], instruction.mnemonic, instruction.available, hint)
    if got != expected:
        raise ValueError(f"{raw[:offset + 3].hex()} expected {expected}, got {got}")


def check_lock(raw, row, instruction, detail, diagnostics):
    """Verify the archived F0 cases, all of which have a memory destination."""
    op = raw[1]
    name = LOCK_OPS[op]
    label = "XCHG" if name == "xchg" else name.upper() + "_LOCK"
    immediate = {0x80: (7, 1), 0x81: (7, 4), 0x83: (7, 1)}.get(op)
    if (row["iclass"] != label or not row["valid"] or instruction.mnemonic != name
            or not instruction.available or diagnostics.lock != X86Lock.ALLOWED
            or diagnostics.hint is not None or instruction.operands[0].kind != Kind.MEM
            or not (instruction.effects.reads & instruction.effects.writes & 1)
            or detail.displacement != (3, 4) or detail.immediate != immediate):
        raise ValueError(f"{raw[:2].hex()} expected a locked {name} with a memory destination")


def compare(cpu, rows):
    counts = Counter()
    distinct = set()
    for key, row in rows.items():
        # Shorter keys represent an opcode prefix. The archive's unlisted
        # address and displacement bytes are reconstructed with 90h filler.
        raw = key.ljust(15, b"\x90")
        instruction = decode(cpu.profile, raw)
        length = row["decLength"]
        detail = instruction.x86_details(cpu.flags)
        # The archive's cpl label is not a runtime input.
        diagnostics = instruction.x86_diagnostics()
        lock = raw[0] == 0xf0
        prefix_len = int(raw[0] != 15)
        modrm = prefix_len + (1 if lock else 2)
        if (instruction.advance != length or instruction.replay() != raw[:length]
                or detail.prefix_len != prefix_len or detail.opcode != (modrm - 1, 1)
                or detail.modrm != modrm or diagnostics.hle is not None or diagnostics.fault is not None):
            raise ValueError(f"{cpu.name} {key.hex()} expected length {length} and ModRM at {modrm}, got {instruction}")
        distinct.add(instruction.replay())
        counts["lengths"] += 1
        if lock:
            check_lock(raw, row, instruction, detail, diagnostics)
            counts["allowed_lock"] += 1
            continue
        if diagnostics.lock != X86Lock.ABSENT:
            raise ValueError(f"{cpu.name} {key.hex()} has a spurious LOCK")
        hint = diagnostics.hint
        check_label(raw, row, instruction, hint)
        counts["archive_valid_false"] += int(not row["valid"])
        counts["prefetchw_vs_reserved"] += int(row["iclass"] == "PREFETCHW" and hint == X86Hint.RESERVED)
        # Keep differences visible even where both sides agree on length.
        if row["iclass"] == "NOP":
            if hint == X86Hint.INVALID_OPERAND:
                counts["nop_vs_invalid_operand"] += 1
            elif hint == X86Hint.INACTIVE:
                counts["nop_vs_inactive"] += 1
            elif hint == X86Hint.RESERVED:
                counts["nop_vs_reserved"] += 1
            elif instruction.mnemonic in ("endbr32", "endbr64"):
                counts["nop_vs_endbr"] += 1
            elif instruction.mnemonic != "nop":
                raise ValueError(f"{cpu.name} {key.hex()}: unexpected NOP interpretation")
    counts["distinct"] = len(distinct)
    if counts != Counter(lengths=9273, distinct=9237, archive_valid_false=100,
                         nop_vs_invalid_operand=256, nop_vs_inactive=224, nop_vs_endbr=2,
                         nop_vs_reserved=7482, prefetchw_vs_reserved=96, allowed_lock=21):
        raise ValueError(f"{cpu.name}: review unexpected distribution {counts}")
    return counts


# Pinned JSON has flat records with no nested objects. Verify a record for
# every opcode marker and known archive totals so the parser cannot drop rows.
_ALL = re.compile(rb'\{ "opcode": \[([0-9,]+)\],[^{}]*?"compatMode": (true|false),'
                  rb'"valid": (true|false),"decLength": (\d+),"iclass": "([^"]*)"[^{}]*\}')
# Rows, compatibility rows, distinct padded inputs, distinct nonzero spans,
# nonzero lengths, valid but unavailable, invalid but nonzero, rejected at length zero.
_COUNTS = {
    "isa-6850k.zip": (487351, 0, 275213, 273527, 485658, 1882, 2158, 1691),
    "isa-9750h.zip": (473737, 0, 265055, 263250, 471924, 1811, 2166, 1810),
    "isa-9980xe.zip": (487542, 9, 275403, 273590, 485721, 1810, 2166, 1818),
}
_NAMES = {
    b"FWAIT": b"wait", b"RET_NEAR": b"ret", b"RET_FAR": b"retf",
    b"CALL_NEAR": b"call", b"CALL_FAR": b"call", b"JMP_FAR": b"jmp",
    b"MOV_CR": b"mov", b"MOV_DR": b"mov", b"XLAT": b"xlatb", b"SHL": b"sal",
    b"PUSHFQ": b"pushf", b"POPFQ": b"popf", b"PEXTRW_SSE4": b"pextrw",
    b"MOVSD_XMM": b"movsd", b"CMPSD_XMM": b"cmpsd",
    b"FENI8087_NOP": b"fneni", b"FDISI8087_NOP": b"fndisi", b"FSETPM287_NOP": b"fnsetpm",
}
_CC = {b"NB": b"ae", b"Z": b"e", b"NZ": b"ne", b"NBE": b"a", b"NL": b"ge", b"NLE": b"g"}


def same_operation(label, name, raw, prefixes):
    if label.lower() == name or _NAMES.get(label) == name:
        return True
    if label == b"NOP" or label in (b"PREFETCH_RESERVED", b"PREFETCH_EXCLUSIVE"):
        # The dedicated hint comparison verifies every selector and profile.
        start = int(raw[0] in (0x66, 0xf2, 0xf3))
        return raw[start] == 15 and raw[start + 1] in OPCODES and name in (
            b"reservednop", b"prefetch", b"prefetchw", b"prefetchwt1",
            b"prefetchit0", b"prefetchit1", b"cldemote", b"rdsspd", b"endbr32", b"endbr64")
    if label == b"WBINVD":
        return name == b"wbnoinvd" and raw.startswith(b"\xf3\x0f\x09")
    if label.endswith(b"_LOCK"):
        return 0xf0 in prefixes and label[:-5].lower() == name
    # The archive also uses REP_ on F2 non-comparison strings. Only
    # compare the operation here. F2 does not establish a repeat count.
    for repeat, candidates in ((b"REP_", (0xf3, 0xf2)), (b"REPE_", (0xf3,)), (b"REPNE_", (0xf2,))):
        if label.startswith(repeat):
            return any(p in prefixes for p in candidates) and label[len(repeat):].lower() == name
    for base in (b"J", b"SET", b"CMOV"):
        if label.startswith(base) and label[len(base):] in _CC:
            return base.lower() + _CC[label[len(base):]] == name
    return False


def compare_all(cpu, data):
    """Compare native single-step and compact scan across the complete archive."""
    import ctypes as c
    from varcha import Status, _abi as abi

    if not __debug__:
        raise SystemExit("Full Haruspex comparison needs assertions")
    lib = abi.lib()
    profiles = (cpu.profile._raw(), x86_processors(32)[cpu.name].profile._raw())
    # Zero in the archive means there is no decoded reference. In these
    # specific slots the current reader recognizes a disabled instruction.
    recovered = {b"\x0f\x01\xc6": b"wrmsrns", b"\x0f\x01\xc7": b"pbndkb"}
    if cpu.archive != "isa-6850k.zip":
        recovered[b"\x66\x0f\xae\xf8"] = b"pcommit"
    keys, spans = set(), set()
    rows = compat = matched = inactive = negative = rejected = 0
    full = abi.Instruction()
    full.size = c.sizeof(full)
    summary = abi.Summary()
    count, needed, step_need = abi.Size(), abi.Size(), abi.Size()
    for m in _ALL.finditer(data):
        rows += 1
        key = bytes(map(int, m[1].split(b",")))
        legacy = m[2] == b"true"
        compat += legacy
        valid = m[3] == b"true"
        length, label = int(m[4]), m[5]
        raw = key.ljust(15, b"\x90")
        assert 1 <= len(key) <= 4 and len(raw) == 15
        keys.add((legacy, raw))
        p = profiles[legacy]
        a, b = abi.Cursor(), abi.Cursor()
        status = lib.va_step(p, raw, len(raw), 1, a, full, step_need)
        scan = lib.va_scan(p, raw, len(raw), 1, b, summary, c.sizeof(summary), 1, count, needed)
        assert (status, step_need.value) == (scan, needed.value), key.hex()
        assert (a.ip, a.position, a.a, a.b) == (b.ip, b.position, 0, 0)
        assert not b.a and not b.b
        if status:
            assert status in (Status.INVALID, Status.UNSUPPORTED) and not length and not valid, key.hex()
            assert not label and not count.value and not a.position and not a.ip
            rejected += 1
            continue
        assert count.value == 1 and not needed.value
        assert summary.len == summary.advance == full.len == full.advance == a.ip == a.position
        assert (summary.code, summary.flow, summary.available) == (full.code, full.flow, full.available)
        assert summary.position == summary.ip == 0
        if not length:
            assert not valid and not label and not full.available and full.len == len(key)
            assert full.mnemonic == recovered.pop(key), key.hex()
            continue
        assert full.len == length, (key.hex(), length, full.len)
        assert same_operation(label, full.mnemonic, raw, raw[:full.opcode_offset]), (key.hex(), label, full.mnemonic)
        assert not full.available or valid, key.hex()
        matched += 1
        inactive += valid and not full.available
        negative += not valid
        spans.add((legacy, raw[:length]))
    assert not recovered and rows == data.count(b'"opcode"')
    actual = (rows, compat, len(keys), len(spans), matched, inactive, negative, rejected)
    assert actual == _COUNTS[cpu.archive], actual
    print(cpu.name, "full", actual, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path, help="directory with the three unmodified ZIP archives")
    parser.add_argument("--all-records", action="store_true", help="also check every stored boundary and class")
    args = parser.parse_args()
    models = [cpu for cpu in x86_processors().values() if cpu.archive]
    if sorted(cpu.archive for cpu in models) != sorted(ARCHIVES):
        raise ValueError("archive list and processor registry disagree")
    for cpu in models:
        if cpu.flags != X86CPU.ARCHITECTURAL:
            raise ValueError("review separate flag provenance before changing this check")
        path = args.data / cpu.archive
        data = read_archive(path, cpu)
        counts = compare(cpu, read_rows(path, data))
        if args.all_records:
            compare_all(cpu, data)
        del data
        print(cpu.name, " ".join(f"{key}={value}" for key, value in sorted(counts.items())))


if __name__ == "__main__":
    main()
